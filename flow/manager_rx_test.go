package flow

import (
	"net/netip"
	"sync"
	"testing"
)

func rxTestMetadata(srcPort, dstPort uint16) PacketMetadata {
	return PacketMetadata{
		IPVersion:   4,
		Protocol:    ProtocolTCP,
		Source:      Endpoint{Addr: netip.MustParseAddr("10.0.0.2"), Port: srcPort},
		Destination: Endpoint{Addr: netip.MustParseAddr("10.0.0.3"), Port: dstPort},
	}
}

// reverseMetadata returns the metadata of the reply packet of md.
func reverseMetadata(md PacketMetadata) PacketMetadata {
	md.Source, md.Destination = md.Destination, md.Source
	return md
}

func TestAddRxUpdatesExistingFlow(t *testing.T) {
	m := NewManager()
	snap, _ := m.ObserveTx(rxTestMetadata(49152, 443), 100, EgressIP)

	if !m.AddRx(snap.ID, 120) {
		t.Fatal("AddRx: got false for existing flow")
	}
	got, ok := m.GetByID(snap.ID)
	if !ok {
		t.Fatal("flow vanished")
	}
	if got.RxPackets != 1 {
		t.Errorf("RxPackets: got %d, want 1", got.RxPackets)
	}
	if got.RxBytes != 120 {
		t.Errorf("RxBytes: got %d, want 120", got.RxBytes)
	}
	if got.TxPackets != 1 || got.TxBytes != 100 {
		t.Errorf("Tx changed: got %d/%d, want 1/100", got.TxPackets, got.TxBytes)
	}
	if got.LastSeen.Before(snap.LastSeen) {
		t.Errorf("LastSeen went backwards: %v < %v", got.LastSeen, snap.LastSeen)
	}
}

func TestAddRxUnknownFlow(t *testing.T) {
	m := NewManager()
	if m.AddRx(999, 10) {
		t.Fatal("AddRx: got true for unknown flow")
	}
	if n := len(m.Snapshot()); n != 0 {
		t.Errorf("flows: got %d, want 0", n)
	}
}

func TestAddRxConcurrentWithSnapshot(t *testing.T) {
	const workers = 4
	const rounds = 1000
	m := NewManager()
	snap, _ := m.ObserveTx(rxTestMetadata(49152, 443), 100, EgressIP)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				m.AddRx(snap.ID, 10)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			m.Snapshot()
		}
	}()
	wg.Wait()

	got, _ := m.GetByID(snap.ID)
	if got.RxPackets != workers*rounds {
		t.Errorf("RxPackets: got %d, want %d", got.RxPackets, workers*rounds)
	}
	if got.RxBytes != workers*rounds*10 {
		t.Errorf("RxBytes: got %d, want %d", got.RxBytes, workers*rounds*10)
	}
}

func TestAddRxForMetadataReverseDirection(t *testing.T) {
	m := NewManager()
	md := rxTestMetadata(49152, 443)
	snap, _ := m.ObserveTx(md, 100, EgressIP)

	id, ok := m.AddRxForMetadata(reverseMetadata(md), 60)
	if !ok {
		t.Fatal("AddRxForMetadata: got false for reply of existing flow")
	}
	if id != snap.ID {
		t.Errorf("ID: got %d, want %d", id, snap.ID)
	}
	got, _ := m.GetByID(snap.ID)
	if got.RxPackets != 1 || got.RxBytes != 60 {
		t.Errorf("Rx: got %d/%d, want 1/60", got.RxPackets, got.RxBytes)
	}

	if _, ok := m.AddRxForMetadata(rxTestMetadata(1, 2), 60); ok {
		t.Error("AddRxForMetadata: got true for unknown tuple")
	}
	if n := len(m.Snapshot()); n != 1 {
		t.Errorf("flows: got %d, want 1", n)
	}
}

// BenchmarkAddRxForMetadata measures the per-packet cost of counting a reply
// packet on an existing flow.
func BenchmarkAddRxForMetadata(b *testing.B) {
	m := NewManager()
	md := rxTestMetadata(49152, 443)
	m.ObserveTx(md, 100, EgressIP)
	rev := reverseMetadata(md)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.AddRxForMetadata(rev, 100)
	}
}
