package pathpool

import (
	"time"

	"golang.zx2c4.com/wireguard/scionlog"
)

// BlockSource names the detection mechanism that blocked a path.
type BlockSource string

// Sources of path blocks.
const (
	// BlockSourceSCMP marks a block caused by an SCMP failure report of a router.
	BlockSourceSCMP BlockSource = "scmp"
)

// blockEntry is a block on one path fingerprint.
type blockEntry struct {
	until time.Time
	src   BlockSource
}

// active reports whether the block is still in force at now.
func (b blockEntry) active(now time.Time) bool {
	return b.until.After(now)
}

// blockLocked records a block for fp. It returns true if no active block existed before.
// The caller must hold pp.mu.
func (pp *PathPool) blockLocked(fp string, until time.Time, src BlockSource, now time.Time) bool {
	old, had := pp.blocked[fp]
	isNew := !had || !old.active(now)

	pp.blocked[fp] = blockEntry{until: until, src: src}

	return isNew
}

// Block blocks the path with the given fingerprint until the given time.
// Get leaves blocked paths out; blocks survive refreshes because they are keyed by
// fingerprint. It returns false if no cached path has this fingerprint (nothing is
// recorded then). A new block starts an asynchronous refresh of the affected IA pairs.
func (pp *PathPool) Block(fp string, until time.Time, src BlockSource) bool {
	now := time.Now()

	var pairs []IAPair
	var isNew bool

	pp.mu.Lock()
	for k, entry := range pp.cache {
		if contains(entry.paths, fp) {
			pairs = append(pairs, IAPair{Src: k.src, Dst: k.dst})
		}
	}
	if len(pairs) > 0 {
		isNew = pp.blockLocked(fp, until, src, now)
	}
	pp.mu.Unlock()

	if len(pairs) == 0 {
		return false
	}

	if isNew {
		pp.log.Infof(scionlog.ComponentPath, "[PATHPOOL] path blocked source=%s pairs=%d untilMs=%d",
			src, len(pairs), until.Sub(now).Milliseconds())

		for _, p := range pairs {
			pp.RefreshAsync(p.Src, p.Dst, "path-blocked")
		}
	}

	return true
}

// BlockMatching blocks every cached path, over all IA pairs, for which match returns
// true. It returns the IA pairs that have at least one matching path. match runs under
// the pool lock and must not call back into the pool. For each pair with a newly
// blocked path an asynchronous refresh is started after the lock is released.
func (pp *PathPool) BlockMatching(
	match func(CachedPath) bool, until time.Time, src BlockSource,
) []IAPair {
	now := time.Now()

	var affected, fresh []IAPair

	pp.mu.Lock()
	for k, entry := range pp.cache {
		matched, added := false, false

		for _, p := range entry.paths {
			if !match(p) {
				continue
			}
			matched = true
			if pp.blockLocked(p.Fingerprint, until, src, now) {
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
	pp.mu.Unlock()

	for _, p := range fresh {
		pp.log.Infof(scionlog.ComponentPath,
			"[PATHPOOL] paths blocked source=%s src=%s dst=%s untilMs=%d",
			src, p.Src, p.Dst, until.Sub(now).Milliseconds())
		pp.RefreshAsync(p.Src, p.Dst, "path-blocked")
	}

	return affected
}

// BlockedUntil reports the end and source of an active block on fp.
// It returns false if the path is not blocked or the block has expired.
func (pp *PathPool) BlockedUntil(fp string) (time.Time, BlockSource, bool) {
	pp.mu.Lock()
	defer pp.mu.Unlock()

	b, ok := pp.blocked[fp]
	if !ok || !b.active(time.Now()) {
		return time.Time{}, "", false
	}

	return b.until, b.src, true
}

// dropExpiredBlocksLocked deletes blocks that have ended. The caller must hold pp.mu.
func (pp *PathPool) dropExpiredBlocksLocked(now time.Time) {
	for fp, b := range pp.blocked {
		if !b.active(now) {
			delete(pp.blocked, fp)
		}
	}
}

// filterBlockedLocked returns the paths of valid that are not blocked at now.
// If every path is blocked it returns all of them and allBlocked is true.
// The result is a new slice. The caller must hold pp.mu.
func (pp *PathPool) filterBlockedLocked(
	valid []CachedPath, now time.Time,
) (out []CachedPath, allBlocked bool) {
	out = make([]CachedPath, 0, len(valid))

	for _, p := range valid {
		if b, ok := pp.blocked[p.Fingerprint]; ok && b.active(now) {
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
