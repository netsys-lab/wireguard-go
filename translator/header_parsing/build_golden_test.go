package header_parsing

import (
	"bytes"
	"flag"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files in testdata/build")

// buildGoldenCase describes one BuildSCIONPacket call whose output is pinned
// in testdata/build/<name>.bin.
type buildGoldenCase struct {
	name     string
	srcHost  string
	dstHost  string
	next     slayers.L4ProtocolType
	newLayer func(t *testing.T) gopacket.SerializableLayer
	payload  func(t *testing.T) []byte
}

// serializeLayer returns the bytes of a single layer serialized without
// length or checksum fixes.
func serializeLayer(t *testing.T, l gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := l.SerializeTo(buf, gopacket.SerializeOptions{}); err != nil {
		t.Fatalf("serialize %T: %v", l, err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

// patternBytes returns n bytes with a fixed, non-trivial pattern.
func patternBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

func buildGoldenCases() []buildGoldenCase {
	return []buildGoldenCase{
		{
			name:    "tcp_options_ipv4",
			srcHost: "10.44.25.1",
			dstHost: "10.30.34.100",
			next:    slayers.L4TCP,
			newLayer: func(t *testing.T) gopacket.SerializableLayer {
				return &layers.TCP{
					SrcPort: 52734, DstPort: 8000, Seq: 0x01020304, Ack: 0x0a0b0c0d,
					SYN: true, ACK: true, Window: 64240,
					Options: []layers.TCPOption{
						{OptionType: layers.TCPOptionKindMSS, OptionLength: 4,
							OptionData: []byte{0x05, 0x50}},
						{OptionType: layers.TCPOptionKindSACKPermitted, OptionLength: 2},
						{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10,
							OptionData: []byte{0, 0, 0, 1, 0, 0, 0, 2}},
						{OptionType: layers.TCPOptionKindNop},
						{OptionType: layers.TCPOptionKindWindowScale, OptionLength: 3,
							OptionData: []byte{7}},
					},
				}
			},
			payload: func(t *testing.T) []byte { return patternBytes(13) },
		},
		{
			name:    "tcp_ipv6",
			srcHost: "fd42:42:42::70",
			dstHost: "fc00:10fb:f000::ffff:a1e:2264",
			next:    slayers.L4TCP,
			newLayer: func(t *testing.T) gopacket.SerializableLayer {
				return &layers.TCP{SrcPort: 40000, DstPort: 443, Seq: 7, Ack: 9, ACK: true,
					PSH: true, Window: 512}
			},
			payload: func(t *testing.T) []byte { return patternBytes(1200) },
		},
		{
			name:    "udp_ipv4",
			srcHost: "10.44.25.1",
			dstHost: "10.30.34.100",
			next:    slayers.L4UDP,
			newLayer: func(t *testing.T) gopacket.SerializableLayer {
				return &slayers.UDP{SrcPort: 35000, DstPort: 30041}
			},
			payload: func(t *testing.T) []byte { return patternBytes(101) },
		},
		{
			name:    "scmp_echo_ipv4",
			srcHost: "10.44.25.1",
			dstHost: "10.30.34.100",
			next:    slayers.L4SCMP,
			newLayer: func(t *testing.T) gopacket.SerializableLayer {
				return &slayers.SCMP{
					TypeCode: slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoRequest, 0),
				}
			},
			payload: func(t *testing.T) []byte {
				echo := &slayers.SCMPEcho{Identifier: DefaultSCIONEndhostPort, SeqNumber: 3}
				return append(serializeLayer(t, echo), patternBytes(57)...)
			},
		},
		{
			name:    "scmp_error_ipv6",
			srcHost: "fd42:42:42::70",
			dstHost: "fc00:10fb:f000::ffff:a1e:2264",
			next:    slayers.L4SCMP,
			newLayer: func(t *testing.T) gopacket.SerializableLayer {
				return &slayers.SCMP{
					TypeCode: slayers.CreateSCMPTypeCode(
						slayers.SCMPTypeDestinationUnreachable, 1),
				}
			},
			payload: func(t *testing.T) []byte {
				// 4 unused bytes, then a quoted packet of odd length.
				return append(make([]byte, 4), patternBytes(77)...)
			},
		},
	}
}

// TestBuildSCIONPacketUnchanged checks that BuildSCIONPacket returns exactly
// the bytes stored in testdata/build. Run with -update to rewrite the files.
func TestBuildSCIONPacketUnchanged(t *testing.T) {
	srcIA := mustIA(t, 1, 64496)
	dstIA := mustIA(t, 2, 64497)
	paths := []struct {
		name string
		p    snet.Path
	}{
		{"scion", loadTestPath(t, 0)},
		{"empty", path.Path{}},
	}

	for _, tc := range buildGoldenCases() {
		for _, sp := range paths {
			name := tc.name + "_" + sp.name
			t.Run(name, func(t *testing.T) {
				got, err := BuildSCIONPacket(
					uint16(srcIA.ISD()), uint64(srcIA.AS()),
					uint16(dstIA.ISD()), uint64(dstIA.AS()),
					net.ParseIP(tc.srcHost), net.ParseIP(tc.dstHost),
					0x12345, 0x2e,
					tc.next, tc.newLayer(t), tc.payload(t),
					sp.p, noopLog,
				)
				if err != nil {
					t.Fatalf("BuildSCIONPacket: %v", err)
				}
				file := filepath.Join("testdata", "build", name+".bin")
				if *updateGolden {
					if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(file, got, 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(file)
				if err != nil {
					t.Fatalf("read golden file: %v", err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("bytes differ from %s\n got: %x\nwant: %x", file, got, want)
				}
			})
		}
	}
}
