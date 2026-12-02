package device

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"

	"golang.zx2c4.com/wireguard/flow"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
)

// createOverrideTestPath builds a path from src to dst whose fingerprint is
// derived from the single interface with the given id.
func createOverrideTestPath(src, dst addr.IA, id uint64, expiry time.Time) snet.Path {
	return path.Path{
		NextHop: &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 30001},
		Meta: snet.PathMetadata{
			Interfaces: []snet.PathInterface{{IA: dst, ID: iface.ID(id)}},
			Expiry:     expiry,
		},
		Src: src,
		Dst: dst,
	}
}

// observeOverrideTestFlow creates a flow with the given class and egress kind
// and returns its ID. The port distinguishes flows from each other.
func observeOverrideTestFlow(
	t *testing.T, dev *Device, port uint16, class flow.TrafficClass, egress flow.EgressKind,
) flow.ID {
	t.Helper()
	md := flow.PacketMetadata{
		IPVersion:    4,
		Protocol:     flow.ProtocolUDP,
		Source:       flow.Endpoint{Addr: netip.MustParseAddr("10.0.0.2"), Port: port},
		Destination:  flow.Endpoint{Addr: netip.MustParseAddr("10.0.0.3"), Port: 53},
		TrafficClass: class,
	}
	snap, _ := dev.flowManager.ObserveTx(md, 100, egress)
	return snap.ID
}

// TestSetFlowPathOverrideValidation verifies which flows and fingerprints
// SetFlowPathOverride accepts and which error each rejection returns.
func TestSetFlowPathOverrideValidation(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()

	src := addr.MustParseIA("1-ff00:0:110")
	dst := addr.MustParseIA("1-ff00:0:111")
	p := createOverrideTestPath(src, dst, 1, time.Now().Add(time.Hour))
	pp := pathcache.NewPathPool(&nopRetriever{}, nil)
	pp.Add(src, dst, []snet.Path{p})
	dev.publishSCIONRuntime(nil, pp, nil)

	cached := pp.GetCached(src, dst)
	if len(cached) != 1 || cached[0].Fingerprint == "" {
		t.Fatalf("test path has no fingerprint in cache: %+v", cached)
	}
	fingerprint := cached[0].Fingerprint

	mapped := observeOverrideTestFlow(t, dev, 1001, flow.ClassMappedSCION, flow.EgressSCION)
	dev.rememberSCIONEgress(mapped, src, dst)
	mappedNoState := observeOverrideTestFlow(t, dev, 1002, flow.ClassMappedSCION, flow.EgressSCION)
	native := observeOverrideTestFlow(t, dev, 1003, flow.ClassNativeSCION, flow.EgressSCION)
	ipFlow := observeOverrideTestFlow(t, dev, 1004, flow.ClassPlainIP, flow.EgressIP)

	tests := []struct {
		name        string
		id          flow.ID
		fingerprint string
		wantErr     string
	}{
		{"unknown flow", 9999, fingerprint, "flow_not_found"},
		{"ip flow", ipFlow, fingerprint, "not_scion_flow"},
		{"native flow", native, fingerprint, "not_mapped_flow"},
		{"mapped without state", mappedNoState, fingerprint, "scion_state_unavailable"},
		{"unknown fingerprint", mapped, "does-not-exist", "unknown_fingerprint"},
		{"empty fingerprint", mapped, "", "empty fingerprint"},
		{"valid", mapped, fingerprint, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := dev.SetFlowPathOverride(tc.id, tc.fingerprint)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				dev.flowOverrideMu.Lock()
				got := dev.flowOverrides[tc.id]
				dev.flowOverrideMu.Unlock()
				if got != tc.fingerprint {
					t.Fatalf("override = %q, want %q", got, tc.fingerprint)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestSetFlowPathOverrideNotRunning verifies that SetFlowPathOverride reports
// ErrOverrideNotRunning while no path pool is published.
func TestSetFlowPathOverrideNotRunning(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()

	err := dev.SetFlowPathOverride(1, "fp")
	if !errors.Is(err, ErrOverrideNotRunning) {
		t.Fatalf("error = %v, want ErrOverrideNotRunning", err)
	}
}
