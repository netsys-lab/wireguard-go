package device

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
)

// appPolicy keeps TCP to port 22 of 1-64513 on default (path a) and sends
// flows the app names with m2, and UDP flows it names with m3, to via-b
// (path b). Everything else gets default.
const appPolicy = `{"matchers": [
	{"destination": "[1-64513,0]:22", "policy": "default"},
	{"app_match": "m2", "policy": "via-b"},
	{"app_match": "m3", "protocol": "udp", "policy": "via-b"}
], "policies": {` + defaultOnlyA + `, ` + viaBOnlyB + `}}`

// sentPacket is a packet the app flow test device sent: its flow, its packet
// ID, whether it was held, and the policy and path the data path chose.
type sentPacket struct {
	flowID   flow.ID
	packetID uint64
	held     bool
	policy   string
	fp       string
	err      error
}

// appFlowEnv is a policy test device that asks a test resolver about new
// flows and records every packet it sends, held or direct, in order.
type appFlowEnv struct {
	*policyTestEnv
	sent chan sentPacket
}

// newAppFlowEnv returns an app flow test device with policyJSON loaded and fn
// as resolver (nil: none).
func newAppFlowEnv(t *testing.T, policyJSON string, fn FlowPolicyResolver) *appFlowEnv {
	t.Helper()
	e := &appFlowEnv{policyTestEnv: newPolicyTestEnv(t, policyJSON),
		sent: make(chan sentPacket, 256)}
	e.d.flowPolicy.sendHeld = func(p pendingSCIONPacket, id flow.ID) {
		e.translate(p.packet, id, p.packetID, true)
	}
	if fn != nil {
		e.d.SetFlowPolicyResolver(fn)
	}
	return e
}

// translate translates pkt of flow id as the send path does and records it.
func (e *appFlowEnv) translate(pkt []byte, id flow.ID, packetID uint64, held bool) {
	_, err := e.d.translateMappedEgress(e.tr, pkt, net.IP(pkt[24:40]), net.IP(pkt[8:24]),
		int(header_parsing.DefaultSCIONEndhostPort), id, e.d.flowOverride(id))
	c, _ := e.d.pathChoice(id)
	e.sent <- sentPacket{flowID: id, packetID: packetID, held: held,
		policy: c.Decision.PolicyName, fp: c.Fingerprint, err: err}
}

// packet hands pkt with packetID to the device as the TUN reader does for a
// packet to a SCION-mapped destination: it registers the flow, asks
// admitMappedPacket and sends the packet if it is not held. It returns the
// flow ID and whether the packet was sent at once.
func (e *appFlowEnv) packet(t *testing.T, pkt []byte, packetID uint64) (flow.ID, bool) {
	t.Helper()
	md, err := flow.ParsePacketMetadata(pkt)
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := e.tr.MappedDestinationFor(net.IP(pkt[24:40]))
	if err != nil {
		t.Fatal(err)
	}
	md.SrcIA, md.DstIA, md.SCIONDstIP = mapped.SrcIA.String(), mapped.DstIA.String(), mapped.Host
	md.TrafficClass = flow.ClassMappedSCION
	snap, created := e.d.flowManager.ObserveTx(md, len(pkt), flow.EgressSCION)
	e.d.rememberSCIONEgress(snap.ID, mapped.SrcIA, mapped.DstIA)
	if !e.d.admitMappedPacket(snap, created, true, pkt, packetID,
		int(header_parsing.DefaultSCIONEndhostPort)) {
		return snap.ID, false
	}
	e.translate(pkt, snap.ID, packetID, false)
	return snap.ID, true
}

// waitSent returns the next n sent packets; it fails if they do not come
// within two seconds.
func (e *appFlowEnv) waitSent(t *testing.T, n int) []sentPacket {
	t.Helper()
	var got []sentPacket
	timeout := time.After(2 * time.Second)
	for len(got) < n {
		select {
		case s := <-e.sent:
			got = append(got, s)
		case <-timeout:
			t.Fatalf("want %d sent packets, got %d: %+v", n, len(got), got)
		}
	}
	return got
}

// noneSent fails if a packet is sent within d.
func (e *appFlowEnv) noneSent(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case s := <-e.sent:
		t.Fatalf("want no packet sent, got %+v", s)
	case <-time.After(d):
	}
}

// waitAnswered waits until the held packets of flow id are released and new
// packets go directly; it fails after two seconds.
func (e *appFlowEnv) waitAnswered(t *testing.T, id flow.ID) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.d.flowPolicy.mu.RLock()
		st := e.d.flowPolicy.flows[id]
		done := st != nil && st.phase == appFlowAnswered
		e.d.flowPolicy.mu.RUnlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("flow %d: held packets not released within 2s", id)
		}
		time.Sleep(time.Millisecond)
	}
}

// answer returns a resolver that names ids for every flow and counts its
// calls in calls (if not nil).
func answer(calls *atomic.Int32, ids ...string) FlowPolicyResolver {
	return func(flow.NewFlowEvent) []string {
		if calls != nil {
			calls.Add(1)
		}
		return ids
	}
}

// gated returns a resolver that blocks until open is closed and then names
// ids; calls counts its calls.
func gated(open <-chan struct{}, calls *atomic.Int32, ids ...string) FlowPolicyResolver {
	return func(flow.NewFlowEvent) []string {
		calls.Add(1)
		<-open
		return ids
	}
}

// expectSent fails unless s was sent for flow id under policy over path.
func (e *appFlowEnv) expectSent(t *testing.T, s sentPacket, id flow.ID, policy, path string) {
	t.Helper()
	fp := e.fingerprint(t, policyTestDstIAs[0], path)
	if s.err != nil || s.flowID != id || s.policy != policy || s.fp != fp {
		t.Fatalf("want flow %d sent with policy %q over path %s (%s), got %+v",
			id, policy, path, fp, s)
	}
}

// TestAppAnswerAppliesToFirstPacket verifies that the first packet of a new
// flow waits for the app's answer and already takes the policy of the app
// matcher the answer names, that the question describes the flow, and that
// later packets go directly with the same answer.
func TestAppAnswerAppliesToFirstPacket(t *testing.T) {
	var q atomic.Pointer[flow.NewFlowEvent]
	e := newAppFlowEnv(t, appPolicy, func(ev flow.NewFlowEvent) []string {
		q.Store(&ev)
		return []string{"m2"}
	})
	pkt := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t)

	id, now := e.packet(t, pkt, 1)
	if now {
		t.Fatal("first packet of a new flow: want held, got sent at once")
	}
	first := e.waitSent(t, 1)[0]
	if !first.held {
		t.Fatalf("first packet: want sent after the answer, got %+v", first)
	}
	e.expectSent(t, first, id, "via-b", "b")
	ev := q.Load()
	if ev == nil || ev.FlowID != uint64(id) || ev.Protocol != flow.ProtocolTCP ||
		ev.LocalPort != 40000 || ev.RemotePort != 443 {
		t.Fatalf("question: want flow %d, TCP, ports 40000 -> 443, got %+v", id, ev)
	}

	e.waitAnswered(t, id)
	if _, now := e.packet(t, pkt, 2); !now {
		t.Fatal("packet after the answer: want sent at once, got held")
	}
	e.expectSent(t, e.waitSent(t, 1)[0], id, "via-b", "b")
	t.Logf("question %+v; first and second packet over via-b, path b", *ev)
}

// TestMatcherBeforeAppMatcherWins verifies that the matchers keep the user's
// order: a matcher without app condition before the app matcher wins, even
// if the app names the app matcher.
func TestMatcherBeforeAppMatcherWins(t *testing.T) {
	e := newAppFlowEnv(t, appPolicy, answer(nil, "m2"))
	id, _ := e.packet(t, tcpTo(policyTestDstIAs[0], "10.0.0.5", 22).build(t), 1)
	e.expectSent(t, e.waitSent(t, 1)[0], id, "default", "a")
}

// TestEmptyAnswerUsesOtherMatchers verifies that a flow the app names no ID
// for is sent after the answer and falls to the next matcher without app
// condition.
func TestEmptyAnswerUsesOtherMatchers(t *testing.T) {
	policy := `{"matchers": [{"app_match": "m2", "policy": "default"},
		{"protocol": "tcp", "policy": "via-b"}], "policies": {` +
		defaultOnlyA + `, ` + viaBOnlyB + `}}`
	e := newAppFlowEnv(t, policy, answer(nil))
	id, now := e.packet(t, tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t), 1)
	if now {
		t.Fatal("want held until the empty answer, got sent at once")
	}
	e.expectSent(t, e.waitSent(t, 1)[0], id, "via-b", "b")
}

// TestUnknownIDDoesNotCount verifies that an ID no matcher has does not
// fulfil any app condition.
func TestUnknownIDDoesNotCount(t *testing.T) {
	e := newAppFlowEnv(t, appPolicy, answer(nil, "x9"))
	id, _ := e.packet(t, tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t), 1)
	e.expectSent(t, e.waitSent(t, 1)[0], id, "default", "a")
}

// TestHangingAnswerHoldsOnlyItsFlow verifies that a question the app does not
// answer holds only its own flow: the TUN reader returns at once, no packet
// of the flow leaves, other flows are answered and sent; once the answer
// comes, the held packet is sent.
func TestHangingAnswerHoldsOnlyItsFlow(t *testing.T) {
	open := make(chan struct{})
	e := newAppFlowEnv(t, appPolicy, func(ev flow.NewFlowEvent) []string {
		if ev.RemotePort == 443 {
			<-open
		}
		return []string{"m2"}
	})
	pktA := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t)
	pktB := tcpTo(policyTestDstIAs[0], "10.0.0.5", 8443).build(t)

	start := time.Now()
	idA, now := e.packet(t, pktA, 1)
	if took := time.Since(start); now || took > 50*time.Millisecond {
		t.Fatalf("flow A: want held and the reader back within 50ms, got sent=%v after %v",
			now, took)
	}
	idB, _ := e.packet(t, pktB, 2)
	e.expectSent(t, e.waitSent(t, 1)[0], idB, "via-b", "b")
	e.noneSent(t, 200*time.Millisecond)
	if !e.d.flowWaiting(idA) {
		t.Fatal("flow A: want waiting for the app's answer")
	}

	close(open)
	e.expectSent(t, e.waitSent(t, 1)[0], idA, "via-b", "b")
	if e.d.flowWaiting(idA) {
		t.Fatal("flow A: want no longer waiting after the answer")
	}
}

// TestFivePacketsOneQuestion verifies that five packets of a new flow lead to
// one question, and that all five are sent after the answer in the order
// they arrived.
func TestFivePacketsOneQuestion(t *testing.T) {
	open := make(chan struct{})
	var calls atomic.Int32
	e := newAppFlowEnv(t, appPolicy, gated(open, &calls, "m2"))
	pkt := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t)
	var id flow.ID
	for n := uint64(1); n <= 5; n++ {
		var now bool
		if id, now = e.packet(t, pkt, n); now {
			t.Fatalf("packet %d: want held, got sent at once", n)
		}
	}
	e.noneSent(t, 50*time.Millisecond)
	close(open)
	got := e.waitSent(t, 5)
	for i, s := range got {
		if s.packetID != uint64(i+1) || !s.held {
			t.Fatalf("want held packets 1 to 5 in order, got %+v", got)
		}
		e.expectSent(t, s, id, "via-b", "b")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("want one question, got %d", n)
	}
	e.waitAnswered(t, id)
	if _, now := e.packet(t, pkt, 6); !now {
		t.Fatal("packet 6: want sent at once after the answer")
	}
}

// TestHoldKeeps64Newest verifies that a waiting flow keeps at most 64
// packets: of 70, the 64 newest are sent after the answer, in order, and the
// six oldest are counted as dropped.
func TestHoldKeeps64Newest(t *testing.T) {
	open := make(chan struct{})
	var calls atomic.Int32
	e := newAppFlowEnv(t, appPolicy, gated(open, &calls, "m2"))
	pkt := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t)
	var id flow.ID
	for n := uint64(1); n <= 70; n++ {
		id, _ = e.packet(t, pkt, n)
	}
	close(open)
	got := e.waitSent(t, 64)
	for i, s := range got {
		if s.packetID != uint64(i+7) {
			t.Fatalf("want packets 7 to 70 in order, got packet %d at %d", s.packetID, i)
		}
	}
	e.noneSent(t, 50*time.Millisecond)
	e.d.flowPolicy.mu.RLock()
	dropped := e.d.flowPolicy.flows[id].dropped
	e.d.flowPolicy.mu.RUnlock()
	if dropped != 6 {
		t.Fatalf("want 6 dropped packets counted, got %d", dropped)
	}
}

// TestNoResolverSendsAtOnce verifies that without a resolver (command line)
// the first packet of a new flow is sent at once.
func TestNoResolverSendsAtOnce(t *testing.T) {
	e := newAppFlowEnv(t, appPolicy, nil)
	id, now := e.packet(t, tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t), 1)
	if !now {
		t.Fatal("want sent at once without a resolver")
	}
	e.expectSent(t, e.waitSent(t, 1)[0], id, "default", "a")
}

// TestPingIsNotHeld verifies that a ping is sent at once and the app is not
// asked about it.
func TestPingIsNotHeld(t *testing.T) {
	var calls atomic.Int32
	e := newAppFlowEnv(t, appPolicy, answer(&calls, "m2"))
	ping := testPacket{proto: layers.IPProtocolICMPv6, dstIA: policyTestDstIAs[0],
		dstHost: "10.0.0.5", echoID: 7, echoSeqN: 1}
	if _, now := e.packet(t, ping.build(t), 1); !now {
		t.Fatal("ping: want sent at once")
	}
	e.waitSent(t, 1)
	if n := calls.Load(); n != 0 {
		t.Fatalf("ping: want no question, got %d", n)
	}
}

// TestOverrideAfterAnswer verifies that a manual override does not release a
// waiting flow, that the held packets then take the override, and that the
// policy the app's answer chose is still the flow's policy.
func TestOverrideAfterAnswer(t *testing.T) {
	open := make(chan struct{})
	var calls atomic.Int32
	e := newAppFlowEnv(t, appPolicy, gated(open, &calls, "m2"))
	pkt := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t)
	id, _ := e.packet(t, pkt, 1)
	if err := e.d.SetFlowPathOverride(id, e.fingerprint(t, policyTestDstIAs[0], "a")); err != nil {
		t.Fatal(err)
	}
	e.noneSent(t, 100*time.Millisecond)

	close(open)
	e.expectSent(t, e.waitSent(t, 1)[0], id, "via-b", "a")
	e.waitAnswered(t, id)
	if _, now := e.packet(t, pkt, 2); !now {
		t.Fatal("packet after the answer: want sent at once")
	}
	e.expectSent(t, e.waitSent(t, 1)[0], id, "via-b", "a")
}

// TestResolverPanicKeepsFlowHeld verifies that a panic in the resolver keeps
// the flow waiting: its held packet and later packets are dropped, nothing is
// sent.
func TestResolverPanicKeepsFlowHeld(t *testing.T) {
	var once sync.Once
	asked := make(chan struct{})
	e := newAppFlowEnv(t, appPolicy, func(flow.NewFlowEvent) []string {
		once.Do(func() { close(asked) })
		panic("lookup failed")
	})
	pkt := tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t)
	id, _ := e.packet(t, pkt, 1)
	<-asked
	deadline := time.Now().Add(time.Second)
	for {
		e.d.flowPolicy.mu.RLock()
		phase := e.d.flowPolicy.flows[id].phase
		e.d.flowPolicy.mu.RUnlock()
		if phase == appFlowFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("want the flow marked as failed, phase %d", phase)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, now := e.packet(t, pkt, 2); now {
		t.Fatal("packet after the panic: want not sent")
	}
	e.noneSent(t, 100*time.Millisecond)
	if !e.d.flowWaiting(id) {
		t.Fatal("want the flow still waiting for the app's answer")
	}
}

// TestNonSCIONFlowAskedAside verifies that the app is asked about a new TCP or
// UDP flow without SCION-mapped destination while its packets are not held,
// and that a new SCION-mapped flow is not asked by the flow manager callback
// (the send path asks about it).
func TestNonSCIONFlowAskedAside(t *testing.T) {
	asked := make(chan flow.NewFlowEvent, 4)
	e := newAppFlowEnv(t, appPolicy, func(q flow.NewFlowEvent) []string {
		asked <- q
		return []string{"m2"}
	})
	e.d.flowManager.SetOnFlowCreated(e.d.publishNewFlowEvent)

	ipFlow := flow.PacketMetadata{
		IPVersion:    4,
		Protocol:     flow.ProtocolUDP,
		Source:       flow.Endpoint{Addr: netip.MustParseAddr("10.0.0.2"), Port: 40001},
		Destination:  flow.Endpoint{Addr: netip.MustParseAddr("192.0.2.7"), Port: 53},
		TrafficClass: flow.ClassPlainIP,
	}
	snap, created := e.d.flowManager.ObserveTx(ipFlow, 60, flow.EgressIP)
	if !created {
		t.Fatal("want a new IP flow")
	}
	select {
	case q := <-asked:
		if q.FlowID != uint64(snap.ID) || q.Protocol != flow.ProtocolUDP || q.RemotePort != 53 {
			t.Fatalf("want a question about IP flow %d (UDP to port 53), got %+v", snap.ID, q)
		}
		t.Logf("asked aside: %+v", q)
	case <-time.After(2 * time.Second):
		t.Fatal("IP flow: want the app asked")
	}

	md, err := flow.ParsePacketMetadata(tcpTo(policyTestDstIAs[0], "10.0.0.5", 443).build(t))
	if err != nil {
		t.Fatal(err)
	}
	md.TrafficClass = flow.ClassMappedSCION
	e.d.flowManager.ObserveTx(md, 60, flow.EgressSCION)
	select {
	case q := <-asked:
		t.Fatalf("SCION-mapped flow: want no question from the callback, got %+v", q)
	case <-time.After(50 * time.Millisecond):
	}

	e.d.flowPolicy.mu.RLock()
	n := len(e.d.flowPolicy.flows)
	e.d.flowPolicy.mu.RUnlock()
	if n != 0 {
		t.Fatalf("want no held flow, got %d", n)
	}
}
