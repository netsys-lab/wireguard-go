package header_parsing

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/scionproto/scion/pkg/addr"

	"golang.zx2c4.com/wireguard/translator/pathpolicy"
	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// choicePaths returns three paths with fingerprints fp-1, fp-2 and fp-3 and
// latencies 100 ms, 10 ms and 50 ms.
func choicePaths(srcIA, dstIA addr.IA) []pathpool.CachedPath {
	paths := []pathpool.CachedPath{
		makeTestPathWithLatency(srcIA, dstIA, 10, 100),
		makeTestPathWithLatency(srcIA, dstIA, 20, 10),
		makeTestPathWithLatency(srcIA, dstIA, 30, 50),
	}
	paths[0].Fingerprint, paths[1].Fingerprint, paths[2].Fingerprint = "fp-1", "fp-2", "fp-3"
	return paths
}

// mustEngine loads a policy file into an engine.
func mustEngine(t *testing.T, policyJSON string) *pathpolicy.Engine {
	t.Helper()
	pf, err := pathpolicy.ParsePolicyFile([]byte(policyJSON))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := pathpolicy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// TestPathLookupReportsChoice verifies that the path lookup reports the
// engine, the policy decision and the path it uses: the first path without a
// policy, the policy's first path, a found manual override (with the policy's
// decision kept), and no path for a blocked flow.
func TestPathLookupReportsChoice(t *testing.T) {
	srcIA := addr.MustParseIA("1-ff00:0:110")
	dstIA := addr.MustParseIA("1-ff00:0:111")
	info := pathpolicy.PacketInfo{SrcIA: srcIA, DstIA: dstIA}
	lowLatency := mustEngine(t, `{"matchers": [{"policy": "low"}],
		"policies": {"low": {"ordering": ["meta_latency_asc"]}}}`)
	blockAll := mustEngine(t, blockAllPolicy)

	tests := []struct {
		name       string
		engine     *pathpolicy.Engine
		override   string
		wantFP     string
		wantPolicy string
		wantReason pathpolicy.SelectionReason
		wantErr    error
	}{
		{name: "no policy", wantFP: "fp-1"},
		{name: "policy", engine: lowLatency, wantFP: "fp-2", wantPolicy: "low",
			wantReason: pathpolicy.ReasonPrimary},
		{name: "override beats policy", engine: lowLatency, override: "fp-3", wantFP: "fp-3",
			wantPolicy: "low", wantReason: pathpolicy.ReasonPrimary},
		{name: "unknown override", engine: lowLatency, override: "fp-x", wantFP: "fp-2",
			wantPolicy: "low", wantReason: pathpolicy.ReasonPrimary},
		{name: "blocked", engine: blockAll, wantPolicy: "default",
			wantReason: pathpolicy.ReasonBlockedFallback, wantErr: ErrBlockedByPolicy},
		{name: "override beats blocking", engine: blockAll, override: "fp-3", wantFP: "fp-3",
			wantPolicy: "default", wantReason: pathpolicy.ReasonBlockedFallback},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewTranslator(&mockPool{paths: choicePaths(srcIA, dstIA)}, srcIA, nil, "", nil)
			if tt.engine != nil {
				tr.SetPolicyEngine(tt.engine)
			}

			_, c, err := tr.getPathFromCacheWithOverride(info, tt.override, "")

			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
				t.Fatalf("err: want %v, got %v", tt.wantErr, err)
			}
			d := c.Decision
			if !c.Decided || c.Engine != tt.engine || c.Fingerprint != tt.wantFP ||
				d.PolicyName != tt.wantPolicy || d.SelectionReason != tt.wantReason {
				t.Fatalf("\nwant: decided engine=%p fp=%q policy=%q reason=%q"+
					"\ngot:  decided=%v engine=%p fp=%q policy=%q reason=%q",
					tt.engine, tt.wantFP, tt.wantPolicy, tt.wantReason,
					c.Decided, c.Engine, c.Fingerprint, d.PolicyName, d.SelectionReason)
			}
			t.Logf("fp=%q policy=%q reason=%q err=%v", c.Fingerprint, c.Decision.PolicyName,
				c.Decision.SelectionReason, err)
		})
	}
}

// TestReadOutboundReportsChoice verifies that the outbound translation hands
// the path choice to its caller, also when the policy blocks the packet, and
// reports no choice for packets it does not translate.
func TestReadOutboundReportsChoice(t *testing.T) {
	pkts := LoadPackets(t, "../data/translate_udp_ipv4.bin")
	pkt := pkts[0]
	dstIP := net.IP(pkt[24:40])
	srcIP := net.IP(pkt[8:24])
	srcIA := mustIA(t, 1, 64496)
	dstIA := mustIA(t, 2, 64497)

	tr := newBlockingTranslator(t, srcIA, dstIA)
	_, c, err := tr.ReadOutboundPacketWithOverride(pkt, dstIP, srcIP, 35000, true, "")
	if !errors.Is(err, ErrBlockedByPolicy) || !c.Decided || c.Fingerprint != "" ||
		c.Decision.SelectionReason != pathpolicy.ReasonBlockedFallback {
		t.Fatalf("blocked packet: err=%v choice=%+v", err, c)
	}

	_, c, err = tr.ReadOutboundPacketWithOverride(pkt, net.IPv4(10, 0, 0, 1), srcIP, 35000,
		false, "")
	if err != nil || c.Decided {
		t.Fatalf("IPv4 packet is not translated: err=%v choice=%+v", err, c)
	}
}

// TestSCMPMatcherInDataPath verifies that the data path hands ICMPv6 traffic
// to the policy as protocol "scmp", so that a matcher on scmp chooses its
// policy for a ping, and not for UDP to the same destination.
func TestSCMPMatcherInDataPath(t *testing.T) {
	udp := LoadPackets(t, "../data/translate_udp_ipv4.bin")[0]
	dstIP := net.IP(udp[24:40])
	ping := buildIPv6Packet(t, layers.IPProtocolICMPv6, dstIP,
		&layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)},
		&layers.ICMPv6Echo{Identifier: 7, SeqNumber: 1})
	srcIA := mustIA(t, 1, 64496)
	tr := NewTranslator(&mockPool{paths: choicePaths(srcIA, mustIA(t, 2, 64497))}, srcIA,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 9), Port: 31002}, "", nil)
	tr.SetConfiguredIPv4(netip.MustParseAddr("10.0.0.2"))
	tr.SetPolicyEngine(mustEngine(t, `{"matchers": [{"protocol": "scmp", "policy": "ping"}],
		"policies": {"ping": {"ordering": ["meta_latency_asc"]}}}`))

	for _, tt := range []struct {
		name       string
		pkt        []byte
		wantPolicy string
	}{
		{name: "ICMPv6 echo", pkt: ping, wantPolicy: "ping"},
		{name: "UDP", pkt: udp, wantPolicy: "default"},
	} {
		_, c, err := tr.ReadOutboundPacketWithOverride(tt.pkt, dstIP, net.IP(tt.pkt[8:24]), 35000,
			true, "")
		if err != nil || c.Decision.PolicyName != tt.wantPolicy {
			t.Fatalf("%s: want policy %q, got %q (err %v)", tt.name, tt.wantPolicy,
				c.Decision.PolicyName, err)
		}
		t.Logf("%s -> policy %q, path %s", tt.name, c.Decision.PolicyName, c.Fingerprint)
	}
}

// TestAppMatchesInDataPath verifies that the app_match IDs the caller knows
// for the flow reach the matchers: with the ID of the app matcher the packet
// takes that matcher's policy, without it the default policy.
func TestAppMatchesInDataPath(t *testing.T) {
	pkt := LoadPackets(t, "../data/translate_udp_ipv4.bin")[0]
	dstIP, srcIP := net.IP(pkt[24:40]), net.IP(pkt[8:24])
	srcIA := mustIA(t, 1, 64496)
	engine := mustEngine(t, `{"matchers": [{"app_match": "m2", "policy": "low"}],
		"policies": {"low": {"ordering": ["meta_latency_asc"]}}}`)

	for _, tt := range []struct {
		name        string
		answer      []string
		wantPolicy  string
		wantFP      string
		wantFromApp bool
	}{
		{name: "app named m2", answer: []string{"m2"}, wantPolicy: "low", wantFP: "fp-2",
			wantFromApp: true},
		{name: "no answer", wantPolicy: "default", wantFP: "fp-1"},
		{name: "other ID", answer: []string{"m9"}, wantPolicy: "default", wantFP: "fp-1"},
	} {
		// A new pool per case: the mock hands out its own slice, which the
		// policy sorts in place.
		tr := NewTranslator(&mockPool{paths: choicePaths(srcIA, mustIA(t, 2, 64497))}, srcIA,
			&net.UDPAddr{IP: net.IPv4(127, 0, 0, 9), Port: 31002}, "", nil)
		tr.SetConfiguredIPv4(netip.MustParseAddr("10.0.0.2"))
		tr.SetPolicyEngine(engine)
		_, fp, err := tr.ReadOutboundPacketForFlow(pkt, dstIP, srcIP, 35000, true,
			FlowContext{AppMatches: tt.answer})
		c := fp.Choice
		if err != nil || c.Decision.PolicyName != tt.wantPolicy || c.Fingerprint != tt.wantFP ||
			c.Decision.FromApp != tt.wantFromApp {
			t.Fatalf("%s: want policy %q path %s fromApp %v, got %+v (err %v)", tt.name,
				tt.wantPolicy, tt.wantFP, tt.wantFromApp, c, err)
		}
		t.Logf("%s -> policy %q, path %s, fromApp %v", tt.name, c.Decision.PolicyName,
			c.Fingerprint, c.Decision.FromApp)
	}
}
