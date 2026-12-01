package scionlog

import (
	"sync"
	"time"
)

// otherKey is the key under which events are counted once a Throttle holds
// maxKeys distinct keys that have not expired yet.
const otherKey = "other"

// throttleEntry tracks one key: when its current window started and how many
// events were suppressed since then.
type throttleEntry struct {
	start      time.Time
	suppressed int
}

// Throttle limits how often events with the same key are let through. It is
// safe for concurrent use.
type Throttle struct {
	mu      sync.Mutex
	window  time.Duration
	maxKeys int
	now     func() time.Time
	seen    map[string]*throttleEntry
}

// NewThrottle returns a Throttle that lets the first event of a key through
// and suppresses further events of that key for window. It tracks at most
// maxKeys keys; further keys are counted together under the key "other".
func NewThrottle(window time.Duration, maxKeys int) *Throttle {
	return &Throttle{
		window:  window,
		maxKeys: maxKeys,
		now:     time.Now,
		seen:    make(map[string]*throttleEntry),
	}
}

// Allow reports whether an event with the given key may be logged now. The
// first event of a key returns (true, 0) and opens a window. Events inside
// the window return (false, 0) and are counted. The first event after the
// window returns (true, n) with n the number of events suppressed meanwhile,
// and opens a new window. If the Throttle is full, expired entries are
// removed first; if it is still full, the event is counted under "other".
func (t *Throttle) Allow(key string) (ok bool, suppressed int) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	e, found := t.seen[key]
	if !found {
		if len(t.seen) >= t.maxKeys {
			t.removeExpired(now)
		}
		if len(t.seen) >= t.maxKeys {
			key = otherKey
			e, found = t.seen[key]
		}
	}
	if !found {
		t.seen[key] = &throttleEntry{start: now}
		return true, 0
	}
	if now.Sub(e.start) < t.window {
		e.suppressed++
		return false, 0
	}
	suppressed = e.suppressed
	e.suppressed = 0
	e.start = now
	return true, suppressed
}

// removeExpired deletes all entries whose window has ended, including their
// suppressed counts. The caller must hold t.mu.
func (t *Throttle) removeExpired(now time.Time) {
	for k, e := range t.seen {
		if now.Sub(e.start) >= t.window {
			delete(t.seen, k)
		}
	}
}

// repeatedSuffix is appended to a throttled message that follows suppressed
// events of the same key.
const repeatedSuffix = " (repeated %d times in the last %s)"

// ErrorfEvery logs like Errorf, but only if t lets the key through. If events
// with this key were suppressed since the last logged one, the message ends
// with " (repeated N times in the last <window>)". A nil t disables the
// throttling. The key must consist of
// fixed parts of the message only (no packet IDs, addresses or ports).
func (l *Logger) ErrorfEvery(t *Throttle, key string, comp Component, format string, args ...any) {
	ok, suppressed := true, 0
	if t != nil {
		ok, suppressed = t.Allow(key)
	}
	if !ok {
		return
	}
	if suppressed > 0 {
		format += repeatedSuffix
		args = append(args[:len(args):len(args)], suppressed, t.window)
	}
	l.Errorf(comp, format, args...)
}

// WarnfEvery logs like Warnf, but only if t lets the key through. If events
// with this key were suppressed since the last logged one, the message ends
// with " (repeated N times in the last <window>)". A nil t disables the
// throttling. The key must consist of
// fixed parts of the message only (no packet IDs, addresses or ports).
func (l *Logger) WarnfEvery(t *Throttle, key string, comp Component, format string, args ...any) {
	ok, suppressed := true, 0
	if t != nil {
		ok, suppressed = t.Allow(key)
	}
	if !ok {
		return
	}
	if suppressed > 0 {
		format += repeatedSuffix
		args = append(args[:len(args):len(args)], suppressed, t.window)
	}
	l.Warnf(comp, format, args...)
}
