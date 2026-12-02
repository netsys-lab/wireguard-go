package flow

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzParsePacketMetadata checks that ParsePacketMetadata never panics,
// whatever bytes it is given.
func FuzzParsePacketMetadata(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("..", "translator", "data", "*.bin"))
	for _, name := range files {
		if data, err := os.ReadFile(name); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte{})
	f.Add(make([]byte, 40))
	f.Add(fuzzIPv6UDPSeed())
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _ = ParsePacketMetadata(pkt)
	})
}

// fuzzIPv6UDPSeed returns an IPv6/UDP header whose payload starts with a
// SCION-looking common header nibble.
func fuzzIPv6UDPSeed() []byte {
	pkt := make([]byte, 40+8+12)
	pkt[0] = 0x60
	pkt[6] = 17
	pkt[7] = 64
	pkt[5] = 8 + 12
	pkt[39] = 1
	pkt[23] = 2
	pkt[40], pkt[41] = 0x75, 0x30
	pkt[42], pkt[43] = 0x75, 0x31
	pkt[45] = 8 + 12
	return pkt
}
