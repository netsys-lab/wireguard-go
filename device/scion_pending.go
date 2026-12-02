package device

import (
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/addr"
)

/*
Implements the pending SCION packet queue.

When a SCION-mapped packet arrives but no path is currently cached,
the packet is copied into this queue instead of blocking the TUN reader or dropping the packet immediately.

Packets are grouped by source/destination IA pair and are retried once the asynchronous path refresh completes.
*/

// maxPendingKeys is the maximum number of distinct IA pairs the queue holds packets for.
const maxPendingKeys = 256

type pendingSCIONKey struct {
	src addr.IA
	dst addr.IA
}

type pendingSCIONPacket struct {
	packet   []byte
	isIPv6   bool
	hostPort int
	created  time.Time
	packetID uint64 // SCION packet correlation ID
}

type PendingSCIONQueue struct {
	mu        sync.Mutex
	packets   map[pendingSCIONKey][]pendingSCIONPacket
	maxPerKey int
	maxAge    time.Duration
	lastSweep time.Time
}

func NewPendingSCIONQueue(maxPerKey int, maxAge time.Duration) *PendingSCIONQueue {
	return &PendingSCIONQueue{
		packets:   make(map[pendingSCIONKey][]pendingSCIONPacket),
		maxPerKey: maxPerKey,
		maxAge:    maxAge,
	}
}

// Enqueue stores a copy of pkt for the IA pair src/dst. Packets older than maxAge are dropped
// and, at most once per maxAge, all keys are swept of expired packets (empty keys are deleted).
// A new key evicts the key with the oldest first packet when maxPendingKeys keys exist. Each key
// holds at most maxPerKey packets; the oldest one is dropped first.
func (q *PendingSCIONQueue) Enqueue(src, dst addr.IA, pkt []byte, isIPv6 bool, hostPort int, packetID uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()

	k := pendingSCIONKey{src: src, dst: dst}
	now := time.Now()

	if now.Sub(q.lastSweep) > q.maxAge {
		q.sweepLocked(now)
		q.lastSweep = now
	}

	list := q.packets[k]
	if _, exists := q.packets[k]; !exists && len(q.packets) >= maxPendingKeys {
		q.evictOldestLocked()
	}

	filtered := list[:0]
	for _, p := range list {
		if now.Sub(p.created) <= q.maxAge {
			filtered = append(filtered, p)
		}
	}
	list = filtered

	if len(list) >= q.maxPerKey {
		list = list[1:]
	}

	pktCopy := append([]byte(nil), pkt...)
	list = append(list, pendingSCIONPacket{
		packet:   pktCopy,
		isIPv6:   isIPv6,
		hostPort: hostPort,
		created:  now,
		packetID: packetID,
	})

	q.packets[k] = list
}

func (q *PendingSCIONQueue) Pop(src, dst addr.IA) []pendingSCIONPacket {
	q.mu.Lock()
	defer q.mu.Unlock()

	k := pendingSCIONKey{src: src, dst: dst}
	list := q.packets[k]
	delete(q.packets, k)

	now := time.Now()
	valid := make([]pendingSCIONPacket, 0, len(list))

	for _, p := range list {
		if now.Sub(p.created) <= q.maxAge {
			valid = append(valid, p)
		}
	}

	return valid
}

// sweepLocked removes expired packets from every key and deletes keys left empty.
// The caller must hold q.mu.
func (q *PendingSCIONQueue) sweepLocked(now time.Time) {
	for k, list := range q.packets {
		kept := list[:0]
		for _, p := range list {
			if now.Sub(p.created) <= q.maxAge {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			delete(q.packets, k)
		} else {
			q.packets[k] = kept
		}
	}
}

// evictOldestLocked deletes the key whose first packet is the oldest. The caller must hold q.mu.
func (q *PendingSCIONQueue) evictOldestLocked() {
	var oldestKey pendingSCIONKey
	var oldest time.Time
	found := false
	for k, list := range q.packets {
		if len(list) == 0 {
			oldestKey, found = k, true
			break
		}
		if !found || list[0].created.Before(oldest) {
			oldestKey, oldest, found = k, list[0].created, true
		}
	}
	if found {
		delete(q.packets, oldestKey)
	}
}
