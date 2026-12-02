package header_parsing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

var (
	fastTestSrcIP = net.ParseIP("2001:db8::1")
	fastTestDstIP = net.ParseIP("fc00:10fc:100::ffff:a00:2")
)

// fastTestIPv6 returns the IPv6 header used by the fast parser tests.
func fastTestIPv6(next layers.IPProtocol) *layers.IPv6 {
	return &layers.IPv6{
		Version:      6,
		TrafficClass: 0x42,
		FlowLabel:    0x12345,
		NextHeader:   next,
		HopLimit:     64,
		SrcIP:        fastTestSrcIP,
		DstIP:        fastTestDstIP,
	}
}

// serializeFastTestPacket serializes the layers with lengths and checksums
// fixed and fails the test on error.
func serializeFastTestPacket(t testing.TB, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatalf("serialize test packet: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

// fastTestTCPPacket returns an IPv6/TCP packet with the given options, SYN
// and ACK flags and payload.
func fastTestTCPPacket(
	t testing.TB, opts []layers.TCPOption, syn, ack bool, payload []byte,
) []byte {
	t.Helper()
	ip6 := fastTestIPv6(layers.IPProtocolTCP)
	tcp := &layers.TCP{
		SrcPort: 40000,
		DstPort: 8080,
		Seq:     1000,
		Ack:     2000,
		SYN:     syn,
		ACK:     ack,
		PSH:     len(payload) > 0,
		Window:  64240,
		Options: opts,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}
	return serializeFastTestPacket(t, ip6, tcp, gopacket.Payload(payload))
}

// fastTestUDPPacket returns an IPv6/UDP packet with the given ports and
// payload.
func fastTestUDPPacket(t testing.TB, src, dst uint16, payload []byte) []byte {
	t.Helper()
	ip6 := fastTestIPv6(layers.IPProtocolUDP)
	udp := &layers.UDP{SrcPort: layers.UDPPort(src), DstPort: layers.UDPPort(dst)}
	if err := udp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}
	return serializeFastTestPacket(t, ip6, udp, gopacket.Payload(payload))
}

// loadParserPacket reads a hex dump from testdata/parser; lines starting
// with '#' are comments.
func loadParserPacket(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "parser", name))
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sb.WriteString(line)
	}
	pkt, err := hex.DecodeString(sb.String())
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return pkt
}

var tcpTestOptionSets = map[string][]layers.TCPOption{
	"none": nil,
	"syn": {
		{OptionType: layers.TCPOptionKindMSS, OptionData: []byte{0x05, 0xb4}},
		{OptionType: layers.TCPOptionKindSACKPermitted},
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: make([]byte, 8)},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindWindowScale, OptionData: []byte{7}},
	},
	"timestamps": {
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
	},
	"end of list with padding": {
		{OptionType: layers.TCPOptionKindTimestamps, OptionData: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		{OptionType: layers.TCPOptionKindEndList},
	},
}

// checkEgressParity parses pkt with parseEgressHeaders and, if the fast
// parser accepts it, fails the test unless gopacket.NewPacket with
// gopacket.Default decodes pkt without error into exactly the same IPv6,
// TCP or UDP and payload values. It returns whether the fast parser
// accepted pkt.
func checkEgressParity(t testing.TB, pkt []byte) bool {
	t.Helper()
	h, ok := parseEgressHeaders(pkt)
	if !ok {
		return false
	}
	packet := gopacket.NewPacket(pkt, layers.LayerTypeIPv6, gopacket.Default)
	if el := packet.ErrorLayer(); el != nil {
		t.Fatalf("fast parser accepted a packet gopacket fails on: %v", el.Error())
	}
	g, _ := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	if g == nil {
		t.Fatal("gopacket found no IPv6 layer")
	}
	f := h.ip6
	if f.Version != g.Version || f.TrafficClass != g.TrafficClass ||
		f.FlowLabel != g.FlowLabel || f.Length != g.Length ||
		f.NextHeader != g.NextHeader || f.HopLimit != g.HopLimit ||
		!bytes.Equal(f.SrcIP, g.SrcIP) || !bytes.Equal(f.DstIP, g.DstIP) ||
		!bytes.Equal(f.Contents, g.Contents) || !bytes.Equal(f.Payload, g.Payload) ||
		f.HopByHop != nil {
		t.Fatalf("IPv6 differs:\nfast     %+v\ngopacket %+v", f, *g)
	}

	switch f.NextHeader {
	case layers.IPProtocolTCP:
		checkTCPParity(t, h, packet)
	case layers.IPProtocolUDP:
		checkUDPParity(t, h, packet)
	default:
		t.Fatalf("fast parser accepted next header %v", f.NextHeader)
	}

	var want []byte
	if app := packet.ApplicationLayer(); app != nil {
		want = app.Payload()
	}
	if !bytes.Equal(h.payload, want) || (h.payload == nil) != (want == nil) {
		t.Fatalf("payload differs: fast %x, gopacket %x", h.payload, want)
	}
	wantLayers := 2
	if want != nil {
		wantLayers = 3
	}
	if n := len(packet.Layers()); n != wantLayers {
		t.Fatalf("gopacket decoded %d layers, want %d", n, wantLayers)
	}
	return true
}

// checkTCPParity compares the TCP header in h with gopacket's TCP layer.
func checkTCPParity(t testing.TB, h egressHeaders, packet gopacket.Packet) {
	t.Helper()
	g, _ := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if g == nil {
		t.Fatal("gopacket found no TCP layer")
	}
	f := h.tcp
	if f.SrcPort != g.SrcPort || f.DstPort != g.DstPort || f.Seq != g.Seq ||
		f.Ack != g.Ack || f.DataOffset != g.DataOffset ||
		f.FIN != g.FIN || f.SYN != g.SYN || f.RST != g.RST || f.PSH != g.PSH ||
		f.ACK != g.ACK || f.URG != g.URG || f.ECE != g.ECE || f.CWR != g.CWR ||
		f.NS != g.NS || f.Window != g.Window || f.Checksum != g.Checksum ||
		f.Urgent != g.Urgent || f.Options != nil ||
		!bytes.Equal(f.Contents, g.Contents) || !bytes.Equal(f.Payload, g.Payload) {
		t.Fatalf("TCP differs:\nfast     %+v\ngopacket %+v", f, *g)
	}
	opts := appendTCPOptions(nil, h.tcpOptions)
	if len(opts) != len(g.Options) {
		t.Fatalf("TCP options differ: fast %v, gopacket %v", opts, g.Options)
	}
	for i := range opts {
		a, b := opts[i], g.Options[i]
		if a.OptionType != b.OptionType || a.OptionLength != b.OptionLength ||
			!bytes.Equal(a.OptionData, b.OptionData) {
			t.Fatalf("TCP option %d differs: fast %v, gopacket %v", i, a, b)
		}
	}
}

// checkUDPParity compares the UDP header in h with gopacket's UDP layer.
func checkUDPParity(t testing.TB, h egressHeaders, packet gopacket.Packet) {
	t.Helper()
	g, _ := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if g == nil {
		t.Fatal("gopacket found no UDP layer")
	}
	f := h.udp
	if f.SrcPort != g.SrcPort || f.DstPort != g.DstPort || f.Length != g.Length ||
		f.Checksum != g.Checksum || !bytes.Equal(f.Contents, g.Contents) ||
		!bytes.Equal(f.Payload, g.Payload) {
		t.Fatalf("UDP differs:\nfast     %+v\ngopacket %+v", f, *g)
	}
}

func TestParseEgressHeadersTCPParity(t *testing.T) {
	flags := map[string][2]bool{"syn": {true, false}, "syn-ack": {true, true}, "ack": {false, true}}
	for optName, opts := range tcpTestOptionSets {
		for flagName, f := range flags {
			for _, n := range []int{0, 1, 1400} {
				pkt := fastTestTCPPacket(t, opts, f[0], f[1], patternBytes(n))
				if !checkEgressParity(t, pkt) {
					t.Errorf("options %q, flags %s, payload %d: fast parser rejected",
						optName, flagName, n)
				}
			}
		}
	}
}

func TestParseEgressHeadersUDPParity(t *testing.T) {
	for _, n := range []int{0, 1, 1400} {
		pkt := fastTestUDPPacket(t, 40001, 9000, patternBytes(n))
		if !checkEgressParity(t, pkt) {
			t.Errorf("payload %d: fast parser rejected", n)
		}
		// Bytes after the IPv6 payload are ignored by both parsers.
		if !checkEgressParity(t, append(pkt, 0xde, 0xad)) {
			t.Errorf("payload %d with trailing bytes: fast parser rejected", n)
		}
	}
}

func TestParseEgressHeadersFallback(t *testing.T) {
	cases := map[string][]byte{}
	for _, name := range []string{
		"hop_by_hop_tcp.hex", "routing_udp.hex", "fragment_udp.hex",
		"destination_options_tcp.hex",
	} {
		cases[name] = loadParserPacket(t, name)
	}
	ip6 := fastTestIPv6(layers.IPProtocolICMPv6)
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)}
	if err := icmp.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}
	cases["icmpv6 echo"] = serializeFastTestPacket(t, ip6, icmp,
		gopacket.Payload([]byte{0, 1, 0, 1, 'p', 'i', 'n', 'g'}))
	// gopacket decodes UDP port 53 as DNS, so its payload is not plain.
	cases["udp to dns port"] = fastTestUDPPacket(t, 40001, 53, []byte("query"))
	cases["udp from dns port"] = fastTestUDPPacket(t, 53, 40001, []byte("reply"))
	cases["tcp with multipath option"] = fastTestTCPPacket(t, []layers.TCPOption{
		{OptionType: 30, OptionData: []byte{0x00, 0x81, 1, 2, 3, 4, 5, 6, 7, 8}},
	}, true, false, nil)
	noNext := fastTestUDPPacket(t, 40001, 9000, []byte("x"))
	noNext[6] = byte(layers.IPProtocolNoNextHeader)
	cases["no next header"] = noNext
	ip4 := fastTestUDPPacket(t, 40001, 9000, []byte("x"))
	ip4[0] = 0x45
	cases["ipv4 version"] = ip4

	for name, pkt := range cases {
		if _, ok := parseEgressHeaders(pkt); ok {
			t.Errorf("%s: fast parser accepted, want fallback", name)
		}
	}
}

func TestParseEgressHeadersMalformed(t *testing.T) {
	tcp := fastTestTCPPacket(t, tcpTestOptionSets["timestamps"], false, true, []byte("data"))
	udp := fastTestUDPPacket(t, 40001, 9000, []byte("data"))
	mod := func(pkt []byte, f func(p []byte)) []byte {
		p := append([]byte(nil), pkt...)
		f(p)
		return p
	}
	cases := map[string][]byte{
		"empty":    nil,
		"39 bytes": udp[:39],
		"payload length 0": mod(udp, func(p []byte) {
			binary.BigEndian.PutUint16(p[4:6], 0)
		}),
		"payload length beyond packet": mod(udp, func(p []byte) {
			binary.BigEndian.PutUint16(p[4:6], uint16(len(p)))
		}),
		"tcp header cut":       tcp[:40+19],
		"tcp data offset 4":    mod(tcp, func(p []byte) { p[52] = 0x40 }),
		"tcp data offset 15":   mod(tcp, func(p []byte) { p[52] = 0xf0 }),
		"tcp option length 1":  mod(tcp, func(p []byte) { p[63] = 1 }),
		"tcp option too long":  mod(tcp, func(p []byte) { p[63] = 40 }),
		"tcp option kind only": tcpWithRawOptions(t, []byte{1, 1, 1, 1}, 3),
		"udp header cut":       udp[:40+7],
		"udp length 7":         mod(udp, func(p []byte) { p[44], p[45] = 0, 7 }),
		"udp length 0":         mod(udp, func(p []byte) { p[44], p[45] = 0, 0 }),
		"udp length beyond payload": mod(udp, func(p []byte) {
			binary.BigEndian.PutUint16(p[44:46], uint16(len(p)-40+1))
		}),
	}
	for name, pkt := range cases {
		if _, ok := parseEgressHeaders(pkt); ok {
			t.Errorf("%s: fast parser accepted, want fallback", name)
		}
	}
}

// tcpWithRawOptions returns an IPv6/TCP packet whose 4 option bytes are
// opts with the byte at index kindAt set to an option kind that needs a
// length byte, so the option is cut off.
func tcpWithRawOptions(t testing.TB, opts []byte, kindAt int) []byte {
	t.Helper()
	pkt := fastTestTCPPacket(t, []layers.TCPOption{
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindNop},
		{OptionType: layers.TCPOptionKindNop},
	}, false, true, nil)
	copy(pkt[60:64], opts)
	pkt[60+kindAt] = byte(layers.TCPOptionKindMSS)
	return pkt
}

var egressHeadersSink egressHeaders

func TestParseEgressHeadersAllocs(t *testing.T) {
	pkts := map[string][]byte{
		"tcp": fastTestTCPPacket(t, tcpTestOptionSets["syn"], true, false, patternBytes(100)),
		"udp": fastTestUDPPacket(t, 40001, 9000, patternBytes(100)),
	}
	for name, pkt := range pkts {
		allocs := testing.AllocsPerRun(1000, func() {
			h, ok := parseEgressHeaders(pkt)
			if !ok {
				t.Fatalf("%s: fast parser rejected", name)
			}
			egressHeadersSink = h
		})
		if allocs != 0 {
			t.Errorf("%s: %v allocs per parse, want 0", name, allocs)
		}
	}
}

// FuzzParseEgressParity checks that the fast parser never panics and that
// every packet it accepts is decoded by gopacket into the same values.
func FuzzParseEgressParity(f *testing.F) {
	for _, opts := range tcpTestOptionSets {
		f.Add(fastTestTCPPacket(f, opts, true, true, patternBytes(16)))
	}
	f.Add(fastTestUDPPacket(f, 40001, 9000, patternBytes(16)))
	f.Add(fastTestUDPPacket(f, 40001, 53, patternBytes(16)))
	for _, name := range []string{
		"hop_by_hop_tcp.hex", "routing_udp.hex", "fragment_udp.hex",
		"destination_options_tcp.hex",
	} {
		f.Add(loadParserPacket(f, name))
	}
	f.Fuzz(func(t *testing.T, pkt []byte) {
		checkEgressParity(t, pkt)
	})
}

// TestTranslateEgressFastPathKeepsInput checks that MSS clamping on the fast
// path changes only the translated packet, not the caller's packet.
func TestTranslateEgressFastPathKeepsInput(t *testing.T) {
	pkt := fastTestTCPPacket(t, tcpTestOptionSets["syn"], true, false, nil)
	copy(pkt[24:40], sameASDst(t).To16())
	if _, ok := parseEgressHeaders(pkt); !ok {
		t.Fatal("fast parser rejected the test packet")
	}
	orig := append([]byte(nil), pkt...)

	tr := newSameASTranslator(t)
	out, _, err := tr.TranslateEgress(pkt, mustParseIP(t, "10.0.0.1"), 0, emptyPathCallback)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pkt, orig) {
		t.Fatal("TranslateEgress changed its input packet")
	}
	clamped, original := []byte{2, 4, 0x04, 0x4c}, []byte{2, 4, 0x05, 0xb4}
	if !bytes.Contains(out, clamped) || bytes.Contains(out, original) {
		t.Fatalf("translated packet does not carry the clamped MSS 1100: %x", out)
	}
}
