package scionlog

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// fakeClock is a manually advanced clock for Throttle tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestThrottle(window time.Duration, maxKeys int) (*Throttle, *fakeClock) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	th := NewThrottle(window, maxKeys)
	th.now = clk.Now
	return th, clk
}

func TestThrottleFirstAllowed(t *testing.T) {
	th, _ := newTestThrottle(time.Minute, 4)
	ok, n := th.Allow("a")
	if !ok || n != 0 {
		t.Fatalf("Allow(a) = %v, %d; want true, 0", ok, n)
	}
}

func TestThrottleSuppressesWithinWindow(t *testing.T) {
	th, clk := newTestThrottle(time.Minute, 4)
	th.Allow("a")
	for i := 0; i < 3; i++ {
		clk.Advance(10 * time.Second)
		if ok, _ := th.Allow("a"); ok {
			t.Fatalf("call %d inside the window was allowed", i)
		}
	}
	if ok, _ := th.Allow("b"); !ok {
		t.Fatal("other key was suppressed")
	}
}

func TestThrottleReportsCountAfterWindow(t *testing.T) {
	th, clk := newTestThrottle(time.Minute, 4)
	th.Allow("a")
	for i := 0; i < 5; i++ {
		th.Allow("a")
	}
	clk.Advance(time.Minute)
	ok, n := th.Allow("a")
	if !ok || n != 5 {
		t.Fatalf("Allow after window = %v, %d; want true, 5", ok, n)
	}
	if ok, _ := th.Allow("a"); ok {
		t.Fatal("new window did not start")
	}
	clk.Advance(time.Minute)
	if ok, n := th.Allow("a"); !ok || n != 1 {
		t.Fatalf("second report = %v, %d; want true, 1", ok, n)
	}
}

func TestThrottleMaxKeys(t *testing.T) {
	th, clk := newTestThrottle(time.Minute, 2)
	th.Allow("a")
	th.Allow("b")
	// Table is full and nothing has expired: c is counted under "other".
	if ok, _ := th.Allow("c"); !ok {
		t.Fatal("first overflow event was suppressed")
	}
	if ok, _ := th.Allow("d"); ok {
		t.Fatal("second overflow event was not counted under other")
	}
	if len(th.seen) > 3 {
		t.Fatalf("table grew to %d entries", len(th.seen))
	}
	// After the window, expired entries are removed and a new key fits.
	clk.Advance(2 * time.Minute)
	if ok, n := th.Allow("e"); !ok || n != 0 {
		t.Fatalf("Allow(e) = %v, %d; want true, 0", ok, n)
	}
}

func TestThrottleConcurrent(t *testing.T) {
	th := NewThrottle(time.Minute, 8)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				th.Allow(fmt.Sprintf("k%d", (g+i)%12))
			}
		}(g)
	}
	wg.Wait()
}

func newCaptureLogger() (*Logger, *[]string, *[]string) {
	var verbose, errs []string
	l := NewLogger(
		func(f string, a ...any) { verbose = append(verbose, fmt.Sprintf(f, a...)) },
		func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) },
	)
	return l, &verbose, &errs
}

func TestErrorfEveryThrottlesAndReportsCount(t *testing.T) {
	l, _, errs := newCaptureLogger()
	th, clk := newTestThrottle(time.Minute, 4)
	for i := 0; i < 4; i++ {
		l.ErrorfEvery(th, "k", ComponentFlow, "failed: %v", i)
	}
	if len(*errs) != 1 || (*errs)[0] != "failed: 0" {
		t.Fatalf("within window got %q", *errs)
	}
	clk.Advance(time.Minute)
	l.ErrorfEvery(th, "k", ComponentFlow, "failed: %v", 9)
	want := "failed: 9 (repeated 3 times in the last 1m0s)"
	if len(*errs) != 2 || (*errs)[1] != want {
		t.Fatalf("after window got %q, want %q", *errs, want)
	}
}

func TestWarnfEveryThrottlesAndReportsCount(t *testing.T) {
	l, verbose, _ := newCaptureLogger()
	th, clk := newTestThrottle(time.Minute, 4)
	for i := 0; i < 3; i++ {
		l.WarnfEvery(th, "k", ComponentFlow, "dropped")
	}
	if len(*verbose) != 1 || (*verbose)[0] != "dropped" {
		t.Fatalf("within window got %q", *verbose)
	}
	clk.Advance(time.Minute)
	l.WarnfEvery(th, "k", ComponentFlow, "dropped")
	want := "dropped (repeated 2 times in the last 1m0s)"
	if len(*verbose) != 2 || (*verbose)[1] != want {
		t.Fatalf("after window got %q, want %q", *verbose, want)
	}
}

func TestWarnfEveryRespectsLevel(t *testing.T) {
	l, verbose, _ := newCaptureLogger()
	cfg := DefaultConfig()
	cfg.Level = LogError
	l.SetConfig(cfg)
	th, _ := newTestThrottle(time.Minute, 4)
	l.WarnfEvery(th, "k", ComponentFlow, "dropped")
	if len(*verbose) != 0 {
		t.Fatalf("warning emitted at level error: %q", *verbose)
	}
}

func TestEveryWithNilThrottleLogsAlways(t *testing.T) {
	l, verbose, errs := newCaptureLogger()
	l.ErrorfEvery(nil, "k", ComponentFlow, "e")
	l.ErrorfEvery(nil, "k", ComponentFlow, "e")
	l.WarnfEvery(nil, "k", ComponentFlow, "w")
	l.WarnfEvery(nil, "k", ComponentFlow, "w")
	if len(*errs) != 2 || len(*verbose) != 2 {
		t.Fatalf("got %d errors, %d warnings; want 2, 2", len(*errs), len(*verbose))
	}
}
