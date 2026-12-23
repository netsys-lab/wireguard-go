package pathpool

import (
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"golang.zx2c4.com/wireguard/scionlog"
)

// BlockSource names the detection mechanism that marked a path broken.
type BlockSource string

// Sources of broken marks.
const (
	// BlockSourceSCMP marks a path reported broken by an SCMP failure report of a router.
	BlockSourceSCMP BlockSource = "scmp"
)

// brokenMark records that a cached path was reported broken.
type brokenMark struct {
	since time.Time
	src   BlockSource
}

// markLocked marks fp as broken in entry unless it is already marked. It returns true
// if a new mark was set. The caller must hold pp.mu and fp must be in entry.paths.
func (entry *pathsEntry) markLocked(fp string, src BlockSource, now time.Time) bool {
	if _, ok := entry.broken[fp]; ok {
		return false
	}

	if entry.broken == nil {
		entry.broken = make(map[string]brokenMark)
	}
	entry.broken[fp] = brokenMark{since: now, src: src}

	return true
}

// MarkBroken marks the path with the given fingerprint as broken for the IA pair.
// Get leaves broken paths out. The mark stays until a refresh of the pair replaces the
// path list; it has no timer. A path that is already marked keeps its first time and
// source. It returns false if the pair has no cached path with this fingerprint. It
// does not start a refresh. A new mark changes the Generation.
func (pp *PathPool) MarkBroken(src, dst addr.IA, fp string, reason BlockSource) bool {
	now := time.Now()

	pp.mu.Lock()
	defer pp.mu.Unlock()

	entry, ok := pp.cache[key{src: src, dst: dst}]
	if !ok || !contains(entry.paths, fp) {
		return false
	}

	if entry.markLocked(fp, reason, now) {
		pp.generation.Add(1)
	}

	return true
}

// MarkBrokenMatching marks every cached path, over all IA pairs, for which match
// returns true as broken (see MarkBroken). It returns the IA pairs that have at least
// one matching path (affected) and, among them, the pairs in which at least one path
// was not marked before (fresh). match runs under the pool lock and must not call
// back into the pool. It does not start a refresh. New marks change the Generation.
func (pp *PathPool) MarkBrokenMatching(
	match func(CachedPath) bool, reason BlockSource,
) (affected, fresh []IAPair) {
	now := time.Now()

	pp.mu.Lock()
	for k, entry := range pp.cache {
		matched, added := false, false

		for _, p := range entry.paths {
			if !match(p) {
				continue
			}
			matched = true
			if entry.markLocked(p.Fingerprint, reason, now) {
				added = true
			}
		}

		pair := IAPair{Src: k.src, Dst: k.dst}
		if matched {
			affected = append(affected, pair)
		}
		if added {
			fresh = append(fresh, pair)
		}
	}
	if len(fresh) > 0 {
		pp.generation.Add(1)
	}
	pp.mu.Unlock()

	for _, p := range fresh {
		pp.log.Infof(scionlog.ComponentPath,
			"[PATHPOOL] paths marked broken source=%s src=%s dst=%s", reason, p.Src, p.Dst)
	}

	return affected, fresh
}

// BrokenSince reports when and why the path with fingerprint fp of the IA pair was
// marked broken. It returns false if the path is not marked.
func (pp *PathPool) BrokenSince(src, dst addr.IA, fp string) (time.Time, BlockSource, bool) {
	pp.mu.Lock()
	defer pp.mu.Unlock()

	entry, ok := pp.cache[key{src: src, dst: dst}]
	if !ok {
		return time.Time{}, "", false
	}

	m, ok := entry.broken[fp]
	if !ok {
		return time.Time{}, "", false
	}

	return m.since, m.src, true
}

// ClearBroken removes the broken mark of the path with fingerprint fp of the IA pair.
// It does nothing if the path is not marked; removing a mark changes the Generation.
func (pp *PathPool) ClearBroken(src, dst addr.IA, fp string) {
	pp.mu.Lock()
	defer pp.mu.Unlock()

	if entry, ok := pp.cache[key{src: src, dst: dst}]; ok {
		if _, marked := entry.broken[fp]; marked {
			delete(entry.broken, fp)
			pp.generation.Add(1)
		}
	}
}

// filterBrokenLocked returns the paths of valid that are not marked broken in entry.
// If every path is marked it returns all of them and allBroken is true.
// The result is a new slice. The caller must hold pp.mu.
func filterBrokenLocked(
	entry *pathsEntry, valid []CachedPath,
) (out []CachedPath, allBroken bool) {
	out = make([]CachedPath, 0, len(valid))

	for _, p := range valid {
		if _, ok := entry.broken[p.Fingerprint]; ok {
			continue
		}
		out = append(out, p)
	}

	if len(out) == 0 {
		out = make([]CachedPath, len(valid))
		copy(out, valid)

		return out, true
	}

	return out, false
}
