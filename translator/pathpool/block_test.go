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

func TestMarkBrokenFiltersGet(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 3)

	if !pp.MarkBroken(src, dst, fps[1], BlockSourceSCMP) {
		t.Fatal("MarkBroken should report a known fingerprint")
	}

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Get returned %d paths, want 2", len(got))
	}
	if hasFingerprint(got, fps[1]) {
		t.Fatal("broken path returned by Get")
	}

	if len(pp.GetCached(src, dst)) != 3 {
		t.Fatal("GetCached must still list broken paths")
	}

	if pp.MarkBroken(src, dst, "unknown", BlockSourceSCMP) {
		t.Fatal("MarkBroken must reject an unknown fingerprint")
	}
}

func TestRefreshClearsBroken(t *testing.T) {
	mock := &MockRetriever{}
	pp, src, dst, paths, fps := newBlockTestPool(t, mock, 3)
	mock.PathsToReturn = paths

	pp.MarkBroken(src, dst, fps[1], BlockSourceSCMP)

	pp.refreshWorker(src, dst, "test", 1000)

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("Get returned %d paths after refresh, want 3", len(got))
	}
	if _, _, ok := pp.BrokenSince(src, dst, fps[1]); ok {
		t.Fatal("refresh left the broken mark in place")
	}
}

func TestBrokenHasNoTimer(t *testing.T) {
	pp, src, dst, paths, fps := newBlockTestPool(t, nil, 3)

	pp.MarkBroken(src, dst, fps[1], BlockSourceSCMP)

	pp.Cleanup()
	pp.Add(src, dst, paths)

	if _, _, ok := pp.BrokenSince(src, dst, fps[1]); !ok {
		t.Fatal("broken mark vanished without a refresh")
	}

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 2 || hasFingerprint(got, fps[1]) {
		t.Fatalf("broken path not filtered: %d paths", len(got))
	}
}

func TestMarkBrokenDoesNotRefresh(t *testing.T) {
	mock := &MockRetriever{}
	pp, src, dst, paths, _ := newBlockTestPool(t, mock, 3)
	mock.PathsToReturn = paths

	before := mock.CallCount.Load()

	pairs, _ := pp.MarkBrokenMatching(func(CachedPath) bool { return true }, BlockSourceSCMP)
	if len(pairs) != 1 || pairs[0] != (IAPair{Src: src, Dst: dst}) {
		t.Fatalf("unexpected pairs: %v", pairs)
	}

	time.Sleep(100 * time.Millisecond)

	if after := mock.CallCount.Load(); after != before {
		t.Fatalf("marking started a refresh: %d calls, want %d", after, before)
	}
}

func TestAllBrokenFallsBack(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 3)

	for _, fp := range fps {
		pp.MarkBroken(src, dst, fp, BlockSourceSCMP)
	}

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("Get returned %d paths when all are broken, want 3", len(got))
	}
}

func TestMarkBrokenMatchingByInterface(t *testing.T) {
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

	if pairs, _ := pp.MarkBrokenMatching(match(otherIA, 2), BlockSourceSCMP); len(pairs) != 0 {
		t.Fatalf("unexpected pairs for foreign IA: %v", pairs)
	}

	pairs, _ := pp.MarkBrokenMatching(match(dst, 2), BlockSourceSCMP)
	if len(pairs) != 1 || pairs[0] != (IAPair{Src: src, Dst: dst}) {
		t.Fatalf("unexpected pairs: %v", pairs)
	}

	for i, fp := range fps {
		_, _, broken := pp.BrokenSince(src, dst, fp)
		if broken != (i == 1) {
			t.Fatalf("path %d broken=%v", i, broken)
		}
	}
}

// TestMarkBrokenMatchingReportsFreshPairs checks that a pair counts as fresh only
// while one of its matching paths was not marked yet.
func TestMarkBrokenMatchingReportsFreshPairs(t *testing.T) {
	pp, src, dst, _, _ := newBlockTestPool(t, nil, 3)
	pair := IAPair{Src: src, Dst: dst}
	all := func(CachedPath) bool { return true }

	steps := []struct {
		describe  string
		wantFresh int
	}{
		{"first report for all paths", 1},
		{"same report again", 0},
	}
	for _, s := range steps {
		affected, fresh := pp.MarkBrokenMatching(all, BlockSourceSCMP)
		if len(affected) != 1 || affected[0] != pair || len(fresh) != s.wantFresh {
			t.Errorf("input: %s\nwant: affected [%v], %d fresh\ngot:  affected %v, fresh %v",
				s.describe, pair, s.wantFresh, affected, fresh)
		}
	}
}

func TestBrokenSinceReportsSource(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 2)

	before := time.Now()
	pp.MarkBroken(src, dst, fps[1], BlockSourceSCMP)
	after := time.Now()

	since, reason, ok := pp.BrokenSince(src, dst, fps[1])
	if !ok || reason != BlockSourceSCMP {
		t.Fatalf("BrokenSince source = %q ok=%v", reason, ok)
	}
	if since.Before(before) || since.After(after) {
		t.Fatalf("since %v outside [%v, %v]", since, before, after)
	}
	if _, _, ok := pp.BrokenSince(src, dst, fps[0]); ok {
		t.Fatal("unmarked path reported as broken")
	}

	time.Sleep(10 * time.Millisecond)
	pp.MarkBroken(src, dst, fps[1], BlockSourceSCMP)

	again, _, _ := pp.BrokenSince(src, dst, fps[1])
	if !again.Equal(since) {
		t.Fatalf("second mark changed since: %v -> %v", since, again)
	}
}

func TestClearBroken(t *testing.T) {
	pp, src, dst, _, fps := newBlockTestPool(t, nil, 3)

	pp.MarkBroken(src, dst, fps[1], BlockSourceSCMP)
	pp.ClearBroken(src, dst, fps[1])

	if _, _, ok := pp.BrokenSince(src, dst, fps[1]); ok {
		t.Fatal("ClearBroken left the mark in place")
	}

	got, err := pp.Get(context.Background(), src, dst)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("Get returned %d paths after ClearBroken, want 3", len(got))
	}
}
