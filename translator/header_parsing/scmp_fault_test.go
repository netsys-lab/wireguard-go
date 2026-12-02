package header_parsing

import (
	"net"
	"net/netip"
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

	"golang.zx2c4.com/wireguard/translator/pathpool"
)

// buildSCMPFaultPacket wraps an SCMP message of the given type in SCION and outer IPv4/UDP.
func buildSCMPFaultPacket(t *testing.T, typ slayers.SCMPType, msg gopacket.SerializableLayer) []byte {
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

	scmp := slayers.SCMP{TypeCode: slayers.CreateSCMPTypeCode(typ, 0)}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true}
	if err := gopacket.SerializeLayers(buf, opts, &scn, &scmp, msg); err != nil {
		t.Fatalf("serialize SCION: %v", err)
	}
	scionBytes := buf.Bytes()

	ip := layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP("10.0.0.2").To4(), DstIP: net.ParseIP("10.0.0.4").To4(),
	}
	udp := layers.UDP{SrcPort: 30042, DstPort: 30041}
	_ = udp.SetNetworkLayerForChecksum(&ip)

	out := gopacket.NewSerializeBuffer()
	opts.ComputeChecksums = true
	if err := gopacket.SerializeLayers(out, opts, &ip, &udp, gopacket.Payload(scionBytes)); err != nil {
		t.Fatalf("serialize outer: %v", err)
	}

	return out.Bytes()
}

// faultTestPath builds a cached path with the given interfaces.
func faultTestPath(ifaces ...snet.PathInterface) pathpool.CachedPath {
	return pathpool.CachedPath{
		Path: path.Path{Meta: snet.PathMetadata{
			Interfaces: ifaces,
			Expiry:     time.Now().Add(time.Hour),
		}},
	}
}

func TestExtractSCMPPathFaultExtIfDown(t *testing.T) {
	ia, _ := addr.ParseIA("1-ff00:0:130")
	pkt := buildSCMPFaultPacket(t, slayers.SCMPTypeExternalInterfaceDown,
		&slayers.SCMPExternalInterfaceDown{IA: ia, IfID: 7})

	f, ok := ExtractSCMPPathFault(pkt)
	if !ok {
		t.Fatal("fault not extracted")
	}
	if f.Kind != PathFaultExternalInterfaceDown || f.IA != ia || f.IfID != 7 {
		t.Fatalf("unexpected fault: %+v", f)
	}

	hit := faultTestPath(snet.PathInterface{IA: ia, ID: iface.ID(7)})
	miss := faultTestPath(snet.PathInterface{IA: ia, ID: iface.ID(8)})
	if !f.Matches(hit) || f.Matches(miss) {
		t.Fatal("Matches must select only the path with interface (IA, 7)")
	}
}

func TestExtractSCMPPathFaultIntConnDown(t *testing.T) {
	ia, _ := addr.ParseIA("1-ff00:0:130")
	other, _ := addr.ParseIA("1-ff00:0:131")
	pkt := buildSCMPFaultPacket(t, slayers.SCMPTypeInternalConnectivityDown,
		&slayers.SCMPInternalConnectivityDown{IA: ia, Ingress: 2, Egress: 3})

	f, ok := ExtractSCMPPathFault(pkt)
	if !ok {
		t.Fatal("fault not extracted")
	}
	if f.Kind != PathFaultInternalConnectivityDown || f.IA != ia || f.Ingress != 2 || f.Egress != 3 {
		t.Fatalf("unexpected fault: %+v", f)
	}

	both := faultTestPath(
		snet.PathInterface{IA: ia, ID: iface.ID(2)}, snet.PathInterface{IA: ia, ID: iface.ID(3)})
	onlyOne := faultTestPath(snet.PathInterface{IA: ia, ID: iface.ID(2)})
	wrongIA := faultTestPath(
		snet.PathInterface{IA: other, ID: iface.ID(2)}, snet.PathInterface{IA: other, ID: iface.ID(3)})

	if !f.Matches(both) {
		t.Fatal("path with both interfaces must match")
	}
	if f.Matches(onlyOne) || f.Matches(wrongIA) {
		t.Fatal("path with one interface or another IA must not match")
	}
}

func TestExtractSCMPPathFaultIgnoresOtherTypes(t *testing.T) {
	echo := buildSCMPFaultPacket(t, slayers.SCMPTypeEchoRequest,
		&slayers.SCMPEcho{Identifier: 1, SeqNumber: 1})
	if _, ok := ExtractSCMPPathFault(echo); ok {
		t.Fatal("echo request must not yield a fault")
	}

	unreach := buildSCMPFaultPacket(t, slayers.SCMPTypeDestinationUnreachable,
		&slayers.SCMPDestinationUnreachable{})
	if _, ok := ExtractSCMPPathFault(unreach); ok {
		t.Fatal("destination unreachable must not yield a fault")
	}

	if _, ok := ExtractSCMPPathFault([]byte{0x45, 0, 0}); ok {
		t.Fatal("short packet must not yield a fault")
	}
}
