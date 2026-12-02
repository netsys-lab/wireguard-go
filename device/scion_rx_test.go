package device

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/flow"
)

// rxTestUDPPacket builds a minimal IPv4/UDP packet with an 8-byte payload.
func rxTestUDPPacket(src, dst [4]byte, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 20+8+8)
	pkt[0] = 0x45
	pkt[2], pkt[3] = 0, byte(len(pkt))
	pkt[8] = 64
	pkt[9] = flow.ProtocolUDP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	pkt[20], pkt[21] = byte(srcPort>>8), byte(srcPort)
	pkt[22], pkt[23] = byte(dstPort>>8), byte(dstPort)
	pkt[25] = 16
	return pkt
}

func TestRxCountedForPlainIP(t *testing.T) {
	d := &Device{flowManager: flow.NewManager()}
	local := [4]byte{10, 0, 0, 2}
	remote := [4]byte{10, 0, 0, 3}

	req := rxTestUDPPacket(local, remote, 40000, 53)
	md, err := flow.ParsePacketMetadata(req)
	if err != nil {
		t.Fatalf("parse request: %v", err)
	}
	snap, _ := d.flowManager.ObserveTx(md, len(req), flow.EgressIP)

	reply := rxTestUDPPacket(remote, local, 53, 40000)
	d.countPlainRx(reply)

	got, ok := d.flowManager.GetByID(snap.ID)
	if !ok {
		t.Fatal("flow missing")
	}
	if got.RxPackets != 1 {
		t.Errorf("RxPackets: got %d, want 1", got.RxPackets)
	}
	if got.RxBytes != uint64(len(reply)) {
		t.Errorf("RxBytes: got %d, want %d", got.RxBytes, len(reply))
	}
	if got.TxPackets != 1 {
		t.Errorf("TxPackets: got %d, want 1", got.TxPackets)
	}
}

func TestRxNotCreatingFlows(t *testing.T) {
	d := &Device{flowManager: flow.NewManager()}

	d.countPlainRx(rxTestUDPPacket([4]byte{10, 0, 0, 3}, [4]byte{10, 0, 0, 2}, 53, 40000))
	d.countPlainRx([]byte{0x45, 0x00}) // unparsable, must be ignored

	if n := len(d.flowManager.Snapshot()); n != 0 {
		t.Errorf("flows: got %d, want 0", n)
	}
	if _, ok := d.flowManager.AddRxForMetadata(flow.PacketMetadata{
		IPVersion: 4,
		Protocol:  flow.ProtocolUDP,
		Source:    flow.Endpoint{Addr: netip.MustParseAddr("10.0.0.3"), Port: 53},
	}, 10); ok {
		t.Error("AddRxForMetadata: got true for unknown tuple")
	}
}
