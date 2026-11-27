package flow

import (
	"net/netip"
	"sync"
	"testing"
)

func raceTestMetadata(port uint16) PacketMetadata {
	return PacketMetadata{
		IPVersion:   4,
		Protocol:    ProtocolTCP,
		Source:      Endpoint{Addr: netip.MustParseAddr("10.0.0.2"), Port: port},
		Destination: Endpoint{Addr: netip.MustParseAddr("10.0.0.3"), Port: 443},
	}
}

// TestObserveTxEnrichConcurrentWithSnapshot enriches existing flows while
// another goroutine takes snapshots. Run with -race.
func TestObserveTxEnrichConcurrentWithSnapshot(t *testing.T) {
	const rounds = 500
	m := NewManager()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			md := raceTestMetadata(uint16(10000 + i))
			md.TrafficClass = ClassUnclassified
			m.ObserveTx(md, 100, EgressUnknown)

			md.SrcIA = "1-64512"
			md.DstIA = "3-64534"
			md.SCIONDstIP = netip.MustParseAddr("10.1.0.1")
			md.TrafficClass = ClassMappedSCION
			m.ObserveTx(md, 100, EgressSCION)
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			_ = m.Snapshot()
		}
	}()

	wg.Wait()

	for _, s := range m.Snapshot() {
		if s.SrcIA != "1-64512" || s.DstIA != "3-64534" || s.TrafficClass != ClassMappedSCION {
			t.Fatalf("flow %d not enriched: %+v", s.ID, s)
		}
	}
}

// BenchmarkObserveTxExisting measures ObserveTx for a flow whose metadata is
// already complete (nothing to enrich).
func BenchmarkObserveTxExisting(b *testing.B) {
	m := NewManager()
	md := raceTestMetadata(40000)
	md.SrcIA = "1-64512"
	md.DstIA = "3-64534"
	md.SCIONDstIP = netip.MustParseAddr("10.1.0.1")
	md.TrafficClass = ClassMappedSCION
	m.ObserveTx(md, 100, EgressSCION)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.ObserveTx(md, 100, EgressSCION)
	}
}
