package header_parsing

import (
	"net"
	"net/netip"
	"testing"
)

// TestScionWireDstHost checks which host is written into the SCION header for
// both kinds of SCION-mapped destinations.
func TestScionWireDstHost(t *testing.T) {
	cases := []struct {
		name string
		dst  string
		want string
	}{
		{"embedded IPv4 host", "fc00:2000:cb00::ffff:10.203.0.82", "10.203.0.82"},
		{"interface host keeps full mapped IPv6", "fc00:3000:e600::82", "fc00:3000:e600::82"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dstIP := net.ParseIP(tc.dst)
			_, _, _, _, host, hostIsIPv4, err := UnmapIPv6(dstIP, 8)
			if err != nil {
				t.Fatalf("UnmapIPv6(%s): %v", tc.dst, err)
			}
			got, err := scionWireDstHost(dstIP, host, hostIsIPv4)
			if err != nil {
				t.Fatalf("scionWireDstHost: %v", err)
			}
			if !got.Equal(net.ParseIP(tc.want)) {
				t.Fatalf("wire host = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestMappedDestinationFor_WireHostMatchesEgress makes sure the host used for
// flow registration (MappedDestination.WireHost) is the one egress translation
// writes into the packet. A difference makes replies unmatchable on ingress.
func TestMappedDestinationFor_WireHostMatchesEgress(t *testing.T) {
	tr := NewTranslator(nil, mustIA(t, 1, 151), &net.UDPAddr{IP: mustParseIP(t, "127.0.0.9"), Port: 31002}, "", noopLog)
	cases := []struct {
		dst      string
		wantHost string
		wantWire string
	}{
		{"fc00:2000:cb00::ffff:10.203.0.82", "10.203.0.82", "10.203.0.82"},
		{"fc00:3000:e600::82", "::82", "fc00:3000:e600::82"},
	}
	for _, tc := range cases {
		t.Run(tc.dst, func(t *testing.T) {
			md, err := tr.MappedDestinationFor(net.ParseIP(tc.dst))
			if err != nil {
				t.Fatalf("MappedDestinationFor(%s): %v", tc.dst, err)
			}
			if md.Host != netip.MustParseAddr(tc.wantHost) {
				t.Errorf("Host = %s, want %s", md.Host, tc.wantHost)
			}
			if md.WireHost != netip.MustParseAddr(tc.wantWire) {
				t.Errorf("WireHost = %s, want %s", md.WireHost, tc.wantWire)
			}
		})
	}
}
