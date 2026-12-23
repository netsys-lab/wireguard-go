package pathpool

import (
	"context"
	"testing"
	"time"
)

// TestGenerationCountsChanges verifies that the generation changes with every
// change of the paths the pool hands out (new path, broken mark set or
// cleared, refresh, expired path removed) and stays the same for lookups and
// for marks that change nothing.
func TestGenerationCountsChanges(t *testing.T) {
	mock := &MockRetriever{}
	pp, src, dst, paths, fps := newBlockTestPool(t, mock, 3)
	mock.PathsToReturn = paths
	ctx := context.Background()

	step := func(name string, wantChange bool, do func()) {
		t.Helper()
		before := pp.Generation()
		do()
		if changed := pp.Generation() != before; changed != wantChange {
			t.Fatalf("%s: want generation changed=%v, got %d -> %d",
				name, wantChange, before, pp.Generation())
		}
		t.Logf("%s: %d -> %d", name, before, pp.Generation())
	}

	step("Get", false, func() { _, _ = pp.Get(ctx, src, dst) })
	step("GetCached", false, func() { pp.GetCached(src, dst) })
	step("Add of a known path", false, func() { pp.Add(src, dst, paths[:1]) })
	step("Add of a new path", true, func() {
		pp.Add(src, dst, append(paths[:0:0],
			createPath(src, dst, 9, time.Now().Add(time.Hour), "127.0.0.1", 30009)))
	})
	step("MarkBroken", true, func() { pp.MarkBroken(src, dst, fps[0], BlockSourceSCMP) })
	step("MarkBroken again", false, func() { pp.MarkBroken(src, dst, fps[0], BlockSourceSCMP) })
	step("ClearBroken", true, func() { pp.ClearBroken(src, dst, fps[0]) })
	step("ClearBroken of an unmarked path", false, func() { pp.ClearBroken(src, dst, fps[0]) })
	step("MarkBrokenMatching", true, func() {
		pp.MarkBrokenMatching(func(p CachedPath) bool { return p.Fingerprint == fps[1] },
			BlockSourceSCMP)
	})
	step("refresh", true, func() { pp.refreshWorker(src, dst, "test", 1000) })
	step("Cleanup without expired paths", false, pp.Cleanup)
	step("Get with an expired path", true, func() {
		pp.Add(src, dst, append(paths[:0:0],
			createPath(src, dst, 8, time.Now().Add(50*time.Millisecond), "127.0.0.1", 30008)))
		time.Sleep(100 * time.Millisecond)
		before := pp.Generation()
		_, _ = pp.Get(ctx, src, dst)
		if pp.Generation() == before {
			t.Fatal("Get that removes an expired path: want generation changed")
		}
	})
}
