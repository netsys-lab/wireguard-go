package pathpool

import (
	"context"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
)

// newBlockTestPool builds a pool with n paths (interface IDs 1..n) for one IA pair.
// It returns the pool, the IA pair, the raw paths and their fingerprints.
func newBlockTestPool(t *testing.T, retriever PathRetriever, n int) (
	*PathPool, addr.IA, addr.IA, []snet.Path, []string,
) {
	t.Helper()

	src, _ := addr.ParseIA("1-ff00:0:110")
	dst, _ := addr.ParseIA("1-ff00:0:111")
	expiry := time.Now().Add(time.Hour)

	paths := make([]snet.Path, 0, n)
	fps := make([]string, 0, n)

	for i := 1; i <= n; i++ {
		p := createPath(src, dst, uint64(i), expiry, "127.0.0.1", 30000+i)
		paths = append(paths, p)
		fps = append(fps, WrapSnetPath(src, dst, p).Fingerprint)
	}

	pp := NewPathPool(retriever, noopLog)
	t.Cleanup(pp.Close)
	pp.Add(src, dst, paths)

	return pp, src, dst, paths, fps
}

func hasFingerprint(paths []CachedPath, fp string) bool {
	for _, p := range paths {
		if p.Fingerprint == fp {
			return true
		}
	}
	return false
}

func TestBlockFiltersGet(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 3)

	if !pp.Block(fps[1], time.Now().Add(time.Hour), BlockSourceSCMP) {
		t.Fatal("Block should report a known fingerprint")
	}

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Get returned %d paths, want 2", len(got))
	}
	if hasFingerprint(got, fps[1]) {
		t.Fatal("blocked path returned by Get")
	}

	if len(pp.GetCached(src, dst)) != 3 {
		t.Fatal("GetCached must still list blocked paths")
	}
}

func TestBlockSurvivesRefresh(t *testing.T) {
	mock := &MockRetriever{}
	pp, src, dst, paths, fps := newBlockTestPool(t, mock, 3)
	mock.PathsToReturn = paths

	pp.Block(fps[1], time.Now().Add(time.Hour), BlockSourceSCMP)

	// Block may start its own refresh; run another one explicitly.
	pp.refreshWorker(src, dst, "test", 1000)

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 2 || hasFingerprint(got, fps[1]) {
		t.Fatalf("blocked path not filtered after refresh: %d paths", len(got))
	}
}

func TestBlockExpires(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 3)

	pp.Block(fps[1], time.Now().Add(20*time.Millisecond), BlockSourceSCMP)
	time.Sleep(30 * time.Millisecond)

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 3 || !hasFingerprint(got, fps[1]) {
		t.Fatalf("expired block still filters: %d paths", len(got))
	}

	if _, _, ok := pp.BlockedUntil(fps[1]); ok {
		t.Fatal("BlockedUntil reports an expired block")
	}

	pp.Cleanup()
	pp.mu.Lock()
	n := len(pp.blocked)
	pp.mu.Unlock()
	if n != 0 {
		t.Fatalf("Cleanup left %d expired blocks", n)
	}
}

func TestAllBlockedFallsBack(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 3)

	until := time.Now().Add(time.Hour)
	for _, fp := range fps {
		pp.Block(fp, until, BlockSourceSCMP)
	}

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("Get returned %d paths when all are blocked, want 3", len(got))
	}
}

func TestBlockMatchingByInterface(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 3)

	otherIA, _ := addr.ParseIA("1-ff00:0:999")

	match := func(ia addr.IA, id uint64) func(CachedPath) bool {
		return func(cp CachedPath) bool {
			meta := cp.Path.Metadata()
			if meta == nil {
				return false
			}
			for _, intf := range meta.Interfaces {
				if intf.IA == ia && intf.ID == iface.ID(id) {
					return true
				}
			}
			return false
		}
	}

	if pairs := pp.BlockMatching(match(otherIA, 2), time.Now().Add(time.Hour), BlockSourceSCMP); len(pairs) != 0 {
		t.Fatalf("unexpected pairs for foreign IA: %v", pairs)
	}

	pairs := pp.BlockMatching(match(dst, 2), time.Now().Add(time.Hour), BlockSourceSCMP)
	if len(pairs) != 1 || pairs[0] != (IAPair{Src: src, Dst: dst}) {
		t.Fatalf("unexpected pairs: %v", pairs)
	}

	for i, fp := range fps {
		_, _, blocked := pp.BlockedUntil(fp)
		if blocked != (i == 1) {
			t.Fatalf("path %d blocked=%v", i, blocked)
		}
	}
}

func TestBlockedUntilReportsSource(t *testing.T) {
	pp, _, _, _, fps := newBlockTestPool(t, nil, 2)

	pp.Block(fps[1], time.Now().Add(time.Hour), BlockSourceSCMP)
	_, src, ok := pp.BlockedUntil(fps[1])
	if !ok || src != BlockSourceSCMP {
		t.Fatalf("BlockedUntil source = %q ok=%v", src, ok)
	}
	if _, _, ok := pp.BlockedUntil(fps[0]); ok {
		t.Fatal("unblocked path reported as blocked")
	}
}
