package header_parsing

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// addDecoderSeeds adds the captured packets in translator/data and a few
// hand-made inputs to the corpus of f.
func addDecoderSeeds(f *testing.F) {
	f.Helper()
	files, _ := filepath.Glob(filepath.Join("..", "data", "*.bin"))
	for _, name := range files {
		if data, err := os.ReadFile(name); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte{})
	f.Add(make([]byte, 40))
	f.Add(ipv6UDPSCIONSeed())
}

// ipv6UDPSCIONSeed returns an IPv6/UDP header followed by a payload that
// starts with a SCION-looking common header.
func ipv6UDPSCIONSeed() []byte {
	pkt := make([]byte, 40+8+12)
	pkt[0] = 0x60
	pkt[5] = 8 + 12
	pkt[6] = 17
	pkt[7] = 64
	pkt[23] = 2
	pkt[39] = 1
	pkt[40], pkt[41] = 0x75, 0x30
	pkt[42], pkt[43] = 0x75, 0x31
	pkt[45] = 8 + 12
	pkt[48] = 0x00
	return pkt
}

// FuzzClassifyIngress checks that ClassifyIngress never panics.
func FuzzClassifyIngress(f *testing.F) {
	addDecoderSeeds(f)
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_ = ClassifyIngress(pkt)
	})
}

// FuzzClassifyEgress checks that ClassifyEgress never panics.
func FuzzClassifyEgress(f *testing.F) {
	addDecoderSeeds(f)
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_ = ClassifyEgress(pkt)
	})
}

// FuzzExtractSCIONTuple checks that ExtractSCIONTuple never panics.
func FuzzExtractSCIONTuple(f *testing.F) {
	addDecoderSeeds(f)
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _ = ExtractSCIONTuple(pkt)
	})
}

// FuzzExtractSCMPInfo checks that ExtractSCMPInfo never panics.
func FuzzExtractSCMPInfo(f *testing.F) {
	addDecoderSeeds(f)
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _ = ExtractSCMPInfo(pkt)
	})
}

// FuzzExtractSCMPPathFault checks that ExtractSCMPPathFault never panics.
func FuzzExtractSCMPPathFault(f *testing.F) {
	addDecoderSeeds(f)
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _ = ExtractSCMPPathFault(pkt)
	})
}

// FuzzTranslateIngress checks that TranslateIngress never panics.
func FuzzTranslateIngress(f *testing.F) {
	addDecoderSeeds(f)
	tr := NewTranslator(nil, mustIA(f, 1, 64496),
		&net.UDPAddr{IP: net.ParseIP("127.0.0.9"), Port: 31002}, "", noopLog)
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _ = tr.TranslateIngress(pkt, nil)
	})
}
