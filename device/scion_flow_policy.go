package device

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/scionlog"
)

// Asking the app about new flows
//
// Only the app knows which app owns a flow. Path policy matchers with an
// app_match ID therefore need the app's answer before the first packet of a
// new flow leaves. When a FlowPolicyResolver is set, the TUN reader holds the
// packets of every new TCP or UDP flow to a SCION-mapped destination and asks
// the resolver in its own goroutine. The answer is the list of app_match IDs
// whose app condition the flow fulfils; the path lookup of every packet of
// the flow then uses it. There is no time limit: without an answer no packet
// of the flow is sent. The TUN reader never waits for an answer.

// FlowPolicyResolver returns the app_match IDs of the path policy matchers
// whose app condition the new flow q fulfils. It may block; it is called once
// per flow, in a goroutine of its own.
type FlowPolicyResolver func(q flow.NewFlowEvent) []string

// maxHeldPackets bounds the packets held per flow while it waits for the
// app's answer; beyond it the oldest held packet is dropped.
const maxHeldPackets = 64

// heldFlowWarnAfter is how long a flow waits for the app's answer before a
// warning is logged (once per flow).
const heldFlowWarnAfter = time.Second

// appFlowPhase is where a flow stands with the app's answer.
type appFlowPhase uint8

const (
	// appFlowAsking: the question is open, packets are held.
	appFlowAsking appFlowPhase = iota
	// appFlowReleasing: the answer is known, the held packets are being
	// sent; new packets are still held behind them.
	appFlowReleasing
	// appFlowAnswered: all held packets are sent, packets go directly.
	appFlowAnswered
	// appFlowFailed: the resolver panicked; the flow keeps waiting and its
	// packets are dropped.
	appFlowFailed
)

// appFlowState is the state of one flow that was asked about.
type appFlowState struct {
	phase   appFlowPhase
	held    []pendingSCIONPacket
	dropped uint64 // packets dropped while the flow was waiting
	answer  []string
}

// flowPolicyState is embedded into Device.
type flowPolicyState struct {
	resolver atomic.Pointer[FlowPolicyResolver]

	mu    sync.RWMutex
	flows map[flow.ID]*appFlowState

	// sendHeld sends a released packet; nil means sendMappedPacket with
	// requeue. Tests replace it to record the order of sent packets.
	sendHeld func(p pendingSCIONPacket, flowID flow.ID)
}

// SetFlowPolicyResolver sets the function that asks the app about new flows;
// nil switches the questions off, and packets of new flows are sent at once.
// Flows asked before keep their answer or, if still open, keep waiting for it.
func (device *Device) SetFlowPolicyResolver(fn FlowPolicyResolver) {
	if fn == nil {
		device.flowPolicy.resolver.Store(nil)
	} else {
		device.flowPolicy.resolver.Store(&fn)
	}
	if device.scionLog != nil {
		device.scionLog.Infof(scionlog.ComponentFlow, "[FLOWPOLICY] ask the app about new flows=%v",
			fn != nil)
	}
}

// flowResolver returns the resolver set with SetFlowPolicyResolver, or nil.
func (device *Device) flowResolver() FlowPolicyResolver {
	if fn := device.flowPolicy.resolver.Load(); fn != nil {
		return *fn
	}
	return nil
}

// admitMappedPacket decides whether the TUN reader translates and sends pkt,
// a packet of the flow snap to a SCION-mapped destination, now (true) or
// whether the packet was held (false). A packet is held if its flow waits for
// the app's answer, or if the flow was just created (created), a resolver is
// set, the destination is a SCION target (scionTarget) and the flow is TCP or
// UDP with a socket; the resolver is then asked in a new goroutine. Held
// packets are copied. Without a resolver, for a flow created before the
// resolver was set, for pings and for flows without SCION target the packet
// is sent at once. admitMappedPacket never waits for the answer.
func (device *Device) admitMappedPacket(snap flow.Snapshot, created, scionTarget bool,
	pkt []byte, packetID uint64, hostPort int,
) bool {
	fp := &device.flowPolicy
	fp.mu.RLock()
	st := fp.flows[snap.ID]
	answered := st != nil && st.phase == appFlowAnswered
	fp.mu.RUnlock()
	if answered {
		return true
	}
	if st == nil {
		if !created || snap.ID == 0 {
			return true
		}
		fn := device.flowResolver()
		if fn == nil {
			return true
		}
		q, ok := flow.NewFlowEventFromSnapshot(snap)
		if !ok {
			return true
		}
		if !scionTarget {
			go device.askAside(fn, q)
			return true
		}
		fp.mu.Lock()
		if fp.flows[snap.ID] == nil {
			if fp.flows == nil {
				fp.flows = make(map[flow.ID]*appFlowState)
			}
			st = &appFlowState{phase: appFlowAsking}
			fp.flows[snap.ID] = st
			device.holdLocked(st, pkt, packetID, hostPort)
			fp.mu.Unlock()
			go device.askApp(fn, q, snap.ID)
			return false
		}
		fp.mu.Unlock()
	}

	fp.mu.Lock()
	defer fp.mu.Unlock()
	st = fp.flows[snap.ID]
	switch st.phase {
	case appFlowAnswered:
		return true
	case appFlowFailed:
		st.dropped++
		return false
	default:
		device.holdLocked(st, pkt, packetID, hostPort)
		return false
	}
}

// holdLocked appends a copy of pkt to the held packets of st, dropping the
// oldest held packet if maxHeldPackets are held. The caller holds
// flowPolicy.mu.
func (device *Device) holdLocked(st *appFlowState, pkt []byte, packetID uint64, hostPort int) {
	if len(st.held) >= maxHeldPackets {
		copy(st.held, st.held[1:])
		st.held = st.held[:len(st.held)-1]
		st.dropped++
	}
	st.held = append(st.held, pendingSCIONPacket{
		packet:   slices.Clone(pkt),
		isIPv6:   true,
		hostPort: hostPort,
		created:  time.Now(),
		packetID: packetID,
	})
}

// askApp asks fn about the flow q (flow flowID) and releases the flow's held
// packets with the answer. If no answer has come after heldFlowWarnAfter, a
// warning is logged. If fn panics, the error is logged, the held packets are
// dropped and the flow keeps waiting.
func (device *Device) askApp(fn FlowPolicyResolver, q flow.NewFlowEvent, flowID flow.ID) {
	warn := time.AfterFunc(heldFlowWarnAfter, func() {
		if device.flowWaiting(flowID) && device.scionLog != nil {
			device.scionLog.Warnf(scionlog.ComponentFlow,
				"[FLOWPOLICY] flow=%d dst=%s waits for the app's answer for %s, "+
					"its packets are held", flowID, device.flowDstIA(flowID), heldFlowWarnAfter)
		}
	})
	defer warn.Stop()

	answer, err := callResolver(fn, q)
	if err != nil {
		fp := &device.flowPolicy
		fp.mu.Lock()
		st := fp.flows[flowID]
		dropped := uint64(len(st.held))
		st.dropped += dropped
		st.held = nil
		st.phase = appFlowFailed
		fp.mu.Unlock()
		if device.scionLog != nil {
			device.scionLog.Errorf(scionlog.ComponentFlow,
				"[FLOWPOLICY] flow=%d dst=%s asking the app failed: %v; "+
					"the flow does not send, %d held packets dropped",
				flowID, device.flowDstIA(flowID), err, dropped)
		}
		return
	}
	device.releaseHeldFlow(flowID, answer)
}

// askAside asks fn about the flow q, whose packets are not held, so that the
// app learns about every new flow the same way. The answer is not used; a
// panic in fn is logged.
func (device *Device) askAside(fn FlowPolicyResolver, q flow.NewFlowEvent) {
	if _, err := callResolver(fn, q); err != nil && device.scionLog != nil {
		device.scionLog.Errorf(scionlog.ComponentFlow,
			"[FLOWPOLICY] flow=%d asking the app failed: %v", q.FlowID, err)
	}
}

// callResolver calls fn with q and turns a panic in fn into an error.
func callResolver(fn FlowPolicyResolver, q flow.NewFlowEvent) (answer []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &resolverPanicError{value: r}
		}
	}()
	return fn(q), nil
}

// resolverPanicError reports a panic in a FlowPolicyResolver.
type resolverPanicError struct{ value any }

func (e *resolverPanicError) Error() string {
	return fmt.Sprintf("resolver panicked: %v", e.value)
}

// releaseHeldFlow stores answer for flowID and sends the flow's held packets
// in their order, also those that arrive while it sends; only when none is
// left are new packets sent directly by the TUN reader, so no packet
// overtakes a held one. Once the device is closed, held packets are dropped.
func (device *Device) releaseHeldFlow(flowID flow.ID, answer []string) {
	fp := &device.flowPolicy
	send := fp.sendHeld
	if send == nil {
		send = func(p pendingSCIONPacket, id flow.ID) { device.sendMappedPacket(p, id, true) }
	}

	fp.mu.Lock()
	st := fp.flows[flowID]
	st.answer = slices.Clone(answer)
	st.phase = appFlowReleasing
	fp.mu.Unlock()

	for {
		fp.mu.Lock()
		batch := st.held
		st.held = nil
		if len(batch) == 0 {
			st.phase = appFlowAnswered
			dropped := st.dropped
			fp.mu.Unlock()
			if dropped > 0 && device.scionLog != nil {
				device.scionLog.Warnf(scionlog.ComponentFlow,
					"[FLOWPOLICY] flow=%d dst=%s dropped %d packets while waiting for the "+
						"app's answer", flowID, device.flowDstIA(flowID), dropped)
			}
			return
		}
		fp.mu.Unlock()
		for _, p := range batch {
			if device.isClosed() {
				continue
			}
			send(p, flowID)
		}
	}
}

// flowAppMatches returns the app's answer for flowID: the app_match IDs the
// app named, or nil if the flow was not asked or has no answer yet.
func (device *Device) flowAppMatches(flowID flow.ID) []string {
	if flowID == 0 {
		return nil
	}
	fp := &device.flowPolicy
	fp.mu.RLock()
	defer fp.mu.RUnlock()
	if st := fp.flows[flowID]; st != nil {
		return st.answer
	}
	return nil
}

// flowWaiting reports whether flowID waits for the app's answer (the
// question is open or asking failed).
func (device *Device) flowWaiting(flowID flow.ID) bool {
	fp := &device.flowPolicy
	fp.mu.RLock()
	defer fp.mu.RUnlock()
	st := fp.flows[flowID]
	return st != nil && (st.phase == appFlowAsking || st.phase == appFlowFailed)
}

// flowDstIA returns the SCION destination of flowID for log lines, or "-" if
// it is not known.
func (device *Device) flowDstIA(flowID flow.ID) string {
	if state, ok := device.getSCIONEgress(flowID); ok {
		return state.DstIA.String()
	}
	return "-"
}
