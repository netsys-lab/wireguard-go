package device

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"

	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
)

// Addresses of the policy test device: the client in 1-64512 with WireGuard
// address 10.0.0.2 sends to SCION hosts in the destination IAs below.
var (
	policyTestSrc    = addr.MustParseIA("1-64512")
	policyTestLocal  = netip.MustParseAddr("10.0.0.2")
	policyTestInner  = net.ParseIP("fd42:42:42::72")
	policyTestDstIAs = []addr.IA{
		addr.MustParseIA("1-64513"), addr.MustParseIA("1-64514"), addr.MustParseIA("2-64520"),
	}
)

// policyTestEnv is a device with a translator, a path pool and a flow manager
// as in a running tunnel. To every destination IA there are two paths: "a"
// leaves 1-64512 through interface 1 (next hop port 30001), "b" through
// interface 3 (next hop port 30003).
type policyTestEnv struct {
	d    *Device
	tr   *header_parsing.Translator
	pool *pathcache.PathPool
}

// newPolicyTestEnv returns a policy test device with the policy file
// policyJSON loaded; an empty policyJSON loads no policy. The paths declare
// no bandwidth.
func newPolicyTestEnv(t *testing.T, policyJSON string) *policyTestEnv {
	t.Helper()
	return newPolicyTestEnvBandwidth(t, policyJSON, 0, 0)
}

// newPolicyTestEnvBandwidth is newPolicyTestEnv with paths a and b declaring
// the bandwidths bwA and bwB in kbit/s for their link (0: not declared).
func newPolicyTestEnvBandwidth(t *testing.T, policyJSON string, bwA, bwB uint64,
) *policyTestEnv {
	t.Helper()
	noop := func(string, ...any) {}
	logger := scionlog.NewLogger(noop, noop)

	pool := pathcache.NewPathPool(nil, logger)
	t.Cleanup(pool.Close)
	expiry := time.Now().Add(time.Hour)
	for _, dst := range policyTestDstIAs {
		var raw []snet.Path
		for _, id := range []uint64{1, 3} {
			var bw []uint64
			if b := map[uint64]uint64{1: bwA, 3: bwB}[id]; b != 0 {
				bw = []uint64{b}
			}
			raw = append(raw, path.Path{
				Src:     policyTestSrc,
				Dst:     dst,
				NextHop: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 30000 + int(id)},
				Meta: snet.PathMetadata{
					Interfaces: []snet.PathInterface{
						{IA: policyTestSrc, ID: iface.ID(id)},
						{IA: dst, ID: iface.ID(id + 1)},
					},
					MTU:       1400,
					Expiry:    expiry,
					Bandwidth: bw,
				},
			})
		}
		pool.Add(policyTestSrc, dst, raw)
	}

	tr := header_parsing.NewTranslator(pool, policyTestSrc,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 9), Port: 31002}, "", logger)
	tr.SetConfiguredIPv4(policyTestLocal)
	if policyJSON != "" {
		pf, err := pathpolicy.ParsePolicyFile([]byte(policyJSON))
		if err != nil {
			t.Fatalf("load policy %s: %v", policyJSON, err)
		}
		engine, err := pathpolicy.NewEngine(pf)
		if err != nil {
			t.Fatal(err)
		}
		tr.SetPolicyEngine(engine)
	}

	d := &Device{
		scionLog:         logger,
		scionErrThrottle: scionlog.NewThrottle(time.Minute, 16),
		flowManager:      flow.NewManager(),
	}
	d.pathPool.Store(pool)
	d.translator.Store(tr)
	return &policyTestEnv{d: d, tr: tr, pool: pool}
}

// fingerprint returns the fingerprint of path "a" or "b" to dst.
func (e *policyTestEnv) fingerprint(t *testing.T, dst addr.IA, name string) string {
	t.Helper()
	port := map[string]int{"a": 30001, "b": 30003}[name]
	for _, p := range e.pool.GetCached(policyTestSrc, dst) {
		if p.NextHop.Port == port {
			return p.Fingerprint
		}
	}
	t.Fatalf("no path %q to %s", name, dst)
	return ""
}

// observe registers the flow of pkt the way the send path does for a packet
// to a SCION-mapped destination and returns its ID.
func (e *policyTestEnv) observe(t *testing.T, pkt []byte) flow.ID {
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
	snap, _ := e.d.flowManager.ObserveTx(md, len(pkt), flow.EgressSCION)
	e.d.rememberSCIONEgress(snap.ID, mapped.SrcIA, mapped.DstIA)
	return snap.ID
}

// send registers the flow of pkt and translates pkt as the send path does,
// including a manual override of the flow. It returns the flow ID and the
// error of the translation.
func (e *policyTestEnv) send(t *testing.T, pkt []byte) (flow.ID, error) {
	t.Helper()
	id := e.observe(t, pkt)
	e.d.flowOverrideMu.RLock()
	overrideFP := e.d.flowOverrides[id]
	e.d.flowOverrideMu.RUnlock()
	_, err := e.d.translateMappedEgress(e.tr, pkt, net.IP(pkt[24:40]), net.IP(pkt[8:24]),
		int(header_parsing.DefaultSCIONEndhostPort), id, overrideFP)
	return id, err
}

// mappedIPv4 returns the SCION-mapped IPv6 address of the IPv4 host in ia
// (AS numbers below 2^19 only).
func mappedIPv4(ia addr.IA, host string) net.IP {
	ip := make(net.IP, net.IPv6len)
	binary.BigEndian.PutUint64(ip[0:8], uint64(0xfc)<<56|uint64(ia.ISD())<<44|uint64(ia.AS())<<24)
	v4 := netip.MustParseAddr(host).As4()
	binary.BigEndian.PutUint64(ip[8:16], uint64(0xffff)<<32|uint64(binary.BigEndian.Uint32(v4[:])))
	return ip
}

// testPacket describes an inner IPv6 packet from the client to a SCION host.
type testPacket struct {
	proto    layers.IPProtocol // TCP, UDP or ICMPv6 (echo request)
	dstIA    addr.IA
	dstHost  string
	srcPort  uint16
	dstPort  uint16
	dscp     uint8
	echoID   uint16
	echoSeqN uint16
}

// build serializes the packet.
func (p testPacket) build(t *testing.T) []byte {
	t.Helper()
	ip6 := &layers.IPv6{
		Version:      6,
		HopLimit:     64,
		TrafficClass: p.dscp << 2,
		NextHeader:   p.proto,
		SrcIP:        policyTestInner,
		DstIP:        mappedIPv4(p.dstIA, p.dstHost),
	}
	var l4 []gopacket.SerializableLayer
	switch p.proto {
	case layers.IPProtocolTCP:
		tcp := &layers.TCP{SrcPort: layers.TCPPort(p.srcPort), DstPort: layers.TCPPort(p.dstPort),
			SYN: true, Window: 1024}
		_ = tcp.SetNetworkLayerForChecksum(ip6)
		l4 = append(l4, tcp)
	case layers.IPProtocolUDP:
		udp := &layers.UDP{SrcPort: layers.UDPPort(p.srcPort), DstPort: layers.UDPPort(p.dstPort)}
		_ = udp.SetNetworkLayerForChecksum(ip6)
		l4 = append(l4, udp, gopacket.Payload("policy"))
	case layers.IPProtocolICMPv6:
		icmp := &layers.ICMPv6{
			TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0),
		}
		_ = icmp.SetNetworkLayerForChecksum(ip6)
		l4 = append(l4, icmp, &layers.ICMPv6Echo{Identifier: p.echoID, SeqNumber: p.echoSeqN})
	default:
		t.Fatalf("unsupported protocol %v", p.proto)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	layersToWrite := append([]gopacket.SerializableLayer{ip6}, l4...)
	if err := gopacket.SerializeLayers(buf, opts, layersToWrite...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// tcpTo returns a TCP packet from local port 40000 to dstHost:dstPort in dstIA.
func tcpTo(dstIA addr.IA, dstHost string, dstPort uint16) testPacket {
	return testPacket{proto: layers.IPProtocolTCP, dstIA: dstIA, dstHost: dstHost,
		srcPort: 40000, dstPort: dstPort}
}

// TestTranslateMappedEgressRemembersChoice verifies that the data path stores
// for each flow how it chose the path, for the send path (flow ID known) and
// for queued packets (flow looked up from the packet), and ignores choices
// that were not decided.
func TestTranslateMappedEgressRemembersChoice(t *testing.T) {
	e := newPolicyTestEnv(t, "")
	dst := policyTestDstIAs[0]

	id, err := e.send(t, tcpTo(dst, "10.0.0.5", 443).build(t))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := e.d.pathChoice(id)
	if !ok || !c.Decided || c.Engine != nil || c.Fingerprint != e.fingerprint(t, dst, "a") {
		t.Fatalf("send path: want choice of path a without policy, got ok=%v %+v", ok, c)
	}

	queued := tcpTo(dst, "10.0.0.5", 80).build(t)
	queuedID := e.observe(t, queued)
	if _, err := e.d.translateMappedEgress(e.tr, queued, net.IP(queued[24:40]),
		net.IP(queued[8:24]), int(header_parsing.DefaultSCIONEndhostPort), 0, ""); err != nil {
		t.Fatal(err)
	}
	if c, ok := e.d.pathChoice(queuedID); !ok || c.Fingerprint != e.fingerprint(t, dst, "a") {
		t.Fatalf("queued packet: want choice stored for flow %d, got ok=%v %+v", queuedID, ok, c)
	}

	e.d.rememberPathChoice(4711, header_parsing.PathChoice{})
	if _, ok := e.d.pathChoice(4711); ok {
		t.Fatal("a choice that was not decided must not be stored")
	}
}
