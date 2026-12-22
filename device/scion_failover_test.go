package device

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path/empty"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"

	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/scionlog"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
)

func TestFailoverConfigFromEnv(t *testing.T) {
	cases := []struct {
		in   string
		want FailoverConfig
	}{
		{"", FailoverConfig{}},
		{"scmp", FailoverConfig{DisableSCMP: true}},
		{" SCMP , other ", FailoverConfig{DisableSCMP: true}},
		{"probe,passive,icmp", FailoverConfig{}},
		{"bogus,,", FailoverConfig{}},
	}

	for _, c := range cases {
		if got := ParseFailoverDisable(c.in); got != c.want {
			t.Errorf("ParseFailoverDisable(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}

	t.Setenv("SCION_FAILOVER_DISABLE", "scmp")
	cfg := ScionDeviceConfigFromEnv().Failover
	if !cfg.DisableSCMP {
		t.Errorf("ScionDeviceConfigFromEnv failover = %+v", cfg)
	}
}

// buildExtIfDownPacket builds an outer IPv4/UDP packet carrying SCMP ExternalInterfaceDown.
func buildExtIfDownPacket(t *testing.T, ia addr.IA, ifID uint64) []byte {
	t.Helper()

	srcIA, _ := addr.ParseIA("1-ff00:0:120")
	dstIA, _ := addr.ParseIA("1-ff00:0:110")

	scn := slayers.SCION{
		NextHdr:  slayers.L4SCMP,
		PathType: empty.PathType,
		DstIA:    dstIA,
		SrcIA:    srcIA,
		Path:     empty.Path{},
	}
	_ = scn.SetSrcAddr(addr.HostIP(netip.MustParseAddr("10.0.0.2")))
	_ = scn.SetDstAddr(addr.HostIP(netip.MustParseAddr("10.0.0.4")))
	scmp := slayers.SCMP{
		TypeCode: slayers.CreateSCMPTypeCode(slayers.SCMPTypeExternalInterfaceDown, 0),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true}
	err := gopacket.SerializeLayers(buf, opts, &scn, &scmp,
		&slayers.SCMPExternalInterfaceDown{IA: ia, IfID: ifID})
	if err != nil {
		t.Fatalf("serialize SCION: %v", err)
	}

	ip := layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP("10.0.0.2").To4(), DstIP: net.ParseIP("10.0.0.4").To4(),
	}
	udp := layers.UDP{SrcPort: 30042, DstPort: 30041}
	_ = udp.SetNetworkLayerForChecksum(&ip)

	out := gopacket.NewSerializeBuffer()
	opts.ComputeChecksums = true
	if err := gopacket.SerializeLayers(out, opts, &ip, &udp, gopacket.Payload(buf.Bytes())); err != nil {
		t.Fatalf("serialize outer: %v", err)
	}

	return out.Bytes()
}

// newFailoverTestDevice builds a Device with a path pool holding two paths
// (interfaces 1 and 2 of the destination IA).
func newFailoverTestDevice(t *testing.T, cfg FailoverConfig) (
	*Device, addr.IA, addr.IA, []pathcache.CachedPath,
) {
	t.Helper()

	src, _ := addr.ParseIA("1-ff00:0:110")
	dst, _ := addr.ParseIA("1-ff00:0:111")
	expiry := time.Now().Add(time.Hour)

	var raw []snet.Path
	for id := 1; id <= 2; id++ {
		raw = append(raw, path.Path{
			Src:     src,
			Dst:     dst,
			NextHop: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 30000 + id},
			Meta: snet.PathMetadata{
				Interfaces: []snet.PathInterface{{IA: dst, ID: iface.ID(id)}},
				Expiry:     expiry,
			},
		})
	}

	noop := func(string, ...any) {}
	logger := scionlog.NewLogger(noop, noop)

	pool := pathcache.NewPathPool(nil, logger)
	t.Cleanup(pool.Close)
	pool.Add(src, dst, raw)

	d := &Device{
		scionLog:         logger,
		scionErrThrottle: scionlog.NewThrottle(time.Minute, 16),
	}
	d.pathPool.Store(pool)
	d.failover.Store(&cfg)

	return d, src, dst, pool.GetCached(src, dst)
}

func TestHandleSCMPPathFaultBlocks(t *testing.T) {
	d, src, dst, paths := newFailoverTestDevice(t, FailoverConfig{})
	pkt := buildExtIfDownPacket(t, dst, 1)

	d.handleSCMPPathFault(pkt)

	pool := d.scionPathPool()
	if _, reason, ok := pool.BrokenSince(src, dst, paths[0].Fingerprint); !ok ||
		reason != pathcache.BlockSourceSCMP {
		t.Fatalf("path 1 not marked broken by SCMP (ok=%v src=%q)", ok, reason)
	}
	if _, _, ok := pool.BrokenSince(src, dst, paths[1].Fingerprint); ok {
		t.Fatal("path 2 must not be marked broken")
	}
}

func TestHandleSCMPPathFaultDisabled(t *testing.T) {
	d, src, dst, paths := newFailoverTestDevice(t, FailoverConfig{DisableSCMP: true})

	d.handleSCMPPathFault(buildExtIfDownPacket(t, dst, 1))

	if _, _, ok := d.scionPathPool().BrokenSince(src, dst, paths[0].Fingerprint); ok {
		t.Fatal("path blocked although SCMP detection is disabled")
	}
}

func TestFlowPathsShowsBlockedPaths(t *testing.T) {
	d, src, dst, paths := newFailoverTestDevice(t, FailoverConfig{})
	d.flowManager = flow.NewManager()

	snap, _ := d.flowManager.ObserveTx(flow.PacketMetadata{
		IPVersion:   4,
		Protocol:    flow.ProtocolTCP,
		Source:      flow.Endpoint{Addr: netip.MustParseAddr("10.0.0.2"), Port: 40000},
		Destination: flow.Endpoint{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443},
	}, 60, flow.EgressSCION)
	d.rememberSCIONEgress(snap.ID, src, dst)

	res := d.SCIONPathsForFlow(snap.ID)
	if len(res.Paths) != 2 || res.Paths[0].Fingerprint != paths[0].Fingerprint {
		t.Fatalf("unexpected unblocked listing: %+v", res.Paths)
	}
	if res.Paths[0].BrokenSince != "" || res.Paths[0].BlockReason != "" {
		t.Fatal("unblocked path must carry no block fields")
	}

	d.handleSCMPPathFault(buildExtIfDownPacket(t, dst, 1))

	res = d.SCIONPathsForFlow(snap.ID)
	if len(res.Paths) != 2 {
		t.Fatalf("unexpected path count: %d", len(res.Paths))
	}
	if res.Paths[0].Fingerprint != paths[1].Fingerprint || res.EffectiveFingerprint != paths[1].Fingerprint {
		t.Fatalf("unblocked path must come first and be effective: %+v", res)
	}
	blocked := res.Paths[1]
	if blocked.Fingerprint != paths[0].Fingerprint || blocked.BlockReason != "scmp" {
		t.Fatalf("blocked path not reported: %+v", blocked)
	}
	since, err := time.Parse(time.RFC3339, blocked.BrokenSince)
	if err != nil || time.Since(since) < -time.Second {
		t.Fatalf("invalid brokenSince %q (%v)", blocked.BrokenSince, err)
	}
}

// TestOverrideClearsBroken verifies that a manual path choice removes the broken mark
// of the chosen path.
func TestOverrideClearsBroken(t *testing.T) {
	d, src, dst, paths := newFailoverTestDevice(t, FailoverConfig{})
	d.flowManager = flow.NewManager()

	snap, _ := d.flowManager.ObserveTx(flow.PacketMetadata{
		IPVersion:    4,
		Protocol:     flow.ProtocolTCP,
		Source:       flow.Endpoint{Addr: netip.MustParseAddr("10.0.0.2"), Port: 40000},
		Destination:  flow.Endpoint{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443},
		TrafficClass: flow.ClassMappedSCION,
	}, 60, flow.EgressSCION)
	d.rememberSCIONEgress(snap.ID, src, dst)

	d.handleSCMPPathFault(buildExtIfDownPacket(t, dst, 1))

	pool := d.scionPathPool()
	if _, _, ok := pool.BrokenSince(src, dst, paths[0].Fingerprint); !ok {
		t.Fatal("path 1 not marked broken")
	}

	if err := d.SetFlowPathOverride(snap.ID, paths[0].Fingerprint); err != nil {
		t.Fatalf("SetFlowPathOverride: %v", err)
	}

	if _, _, ok := pool.BrokenSince(src, dst, paths[0].Fingerprint); ok {
		t.Fatal("override left the broken mark in place")
	}
}

func TestHandleSCMPPathFaultReportsFault(t *testing.T) {
	for _, cfg := range []FailoverConfig{{}, {DisableSCMP: true}} {
		d, _, dst, _ := newFailoverTestDevice(t, cfg)

		if !d.handleSCMPPathFault(buildExtIfDownPacket(t, dst, 1)) {
			t.Fatalf("interface-down message not reported as path fault (cfg=%+v)", cfg)
		}
		if d.handleSCMPPathFault([]byte{0x45, 0, 0, 20}) {
			t.Fatalf("garbage reported as path fault (cfg=%+v)", cfg)
		}
	}
}

func TestDropSCMPPathFault(t *testing.T) {
	cases := []struct {
		fault bool
		class flow.TrafficClass
		want  bool
	}{
		{true, flow.ClassMappedSCION, true},
		{true, flow.ClassNativeSCION, false},
		{false, flow.ClassMappedSCION, false},
		{false, flow.ClassNativeSCION, false},
	}
	for _, c := range cases {
		if got := dropSCMPPathFault(c.fault, c.class); got != c.want {
			t.Errorf("dropSCMPPathFault(%v, %v) = %v, want %v", c.fault, c.class, got, c.want)
		}
	}
}

// failoverLines returns the "[SCION-FAILOVER]" lines a capturing logger collected.
func failoverLines(all []string) []string {
	var out []string
	for _, l := range all {
		if strings.Contains(l, "[SCION-FAILOVER]") {
			out = append(out, l)
		}
	}
	return out
}

// TestHandleSCMPPathFaultLogsEachNewMark checks that every report that marks paths
// as broken for the first time is logged with its kind and interface, also when
// two links fail within a short time, and that repeated reports for paths that are
// already marked are not logged again.
func TestHandleSCMPPathFaultLogsEachNewMark(t *testing.T) {
	d, _, dst, _ := newFailoverTestDevice(t, FailoverConfig{})
	var mu sync.Mutex
	var lines []string
	capture := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	d.scionLog = scionlog.NewLogger(capture, capture)

	steps := []struct {
		ifID     uint64
		wantNew  bool
		describe string
	}{
		{1, true, "first report for interface 1"},
		{2, true, "first report for interface 2, right after interface 1"},
		{1, false, "repeated report for interface 1"},
	}
	for _, s := range steps {
		mu.Lock()
		before := len(failoverLines(lines))
		mu.Unlock()

		d.handleSCMPPathFault(buildExtIfDownPacket(t, dst, s.ifID))

		mu.Lock()
		got := failoverLines(lines)[before:]
		mu.Unlock()
		want := fmt.Sprintf("ExternalInterfaceDown ia=%s ifid=%d", dst, s.ifID)
		switch {
		case s.wantNew && (len(got) != 1 || !strings.Contains(got[0], want)):
			t.Errorf("input: %s\nwant: one line containing %q\ngot:  %q", s.describe, want, got)
		case !s.wantNew && len(got) != 0:
			t.Errorf("input: %s\nwant: no line\ngot:  %q", s.describe, got)
		}
	}
}
