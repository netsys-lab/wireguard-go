package header_parsing

import (
	"net"
	"testing"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/snet/path"
)

// BenchmarkTranslateEgressUDPv4Underlay measures TranslateEgress for a UDP/IPv6
// packet that is wrapped into SCION with a UDP/IPv4 underlay; the path is
// loaded once before the timed loop.
func BenchmarkTranslateEgressUDPv4Underlay(b *testing.B) {
	pkts := LoadPackets(b, "../data/translate_udp_ipv4.bin")
	input := pkts[0]

	srcIA := mustIA(b, 1, 64496)
	nextHop := &net.UDPAddr{IP: mustParseIP(b, "127.0.0.9"), Port: 31002}
	translator := NewTranslator(nil, srcIA, nextHop, "", noopLog)
	hostIP := mustParseIP(b, "10.0.0.1")

	fake := loadTestPath(b, 0)
	cb := func(srcIA, dstIA addr.IA) (path.Path, error) {
		return fake, nil
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := translator.TranslateEgress(input, hostIP, 35000, cb); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkTranslateIngressUDPv4Underlay measures TranslateIngress for a
// UDP/SCION packet with a UDP/IPv4 underlay that is translated back to UDP/IPv6.
func BenchmarkTranslateIngressUDPv4Underlay(b *testing.B) {
	pkts := LoadPackets(b, "../data/translate_udp_ipv4.bin")
	input := pkts[1]

	srcIA := mustIA(b, 1, 64496)
	nextHop := &net.UDPAddr{IP: mustParseIP(b, "127.0.0.9"), Port: 31002}
	translator := NewTranslator(nil, srcIA, nextHop, "", noopLog)
	hostIP := mustParseIP(b, "fc00:20fb:f100::ffff:a00:2")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := translator.TranslateIngress(input, hostIP); err != nil {
			b.Fatal(err)
		}
	}
}
