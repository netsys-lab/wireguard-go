package header_parsing

import (
	"fmt"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers"

	"golang.zx2c4.com/wireguard/translator/pathpool"
)

// Kinds of path faults reported by SCMP error messages.
const (
	PathFaultExternalInterfaceDown    = "ExternalInterfaceDown"
	PathFaultInternalConnectivityDown = "InternalConnectivityDown"
)

// PathFault describes a broken interface or AS-internal connection reported by SCMP.
// For ExternalInterfaceDown, IfID names the failed interface of IA. For
// InternalConnectivityDown, Ingress and Egress name the interface pair of IA between
// which connectivity failed.
type PathFault struct {
	Kind    string
	IA      addr.IA
	IfID    uint64
	Ingress uint64
	Egress  uint64
}

// ExtractSCMPPathFault parses an outer IP/UDP packet that carries SCION and returns the
// path fault it reports. It returns false for anything that is not an SCMP
// ExternalInterfaceDown or InternalConnectivityDown message, or that cannot be decoded.
func ExtractSCMPPathFault(pkt []byte) (PathFault, bool) {
	if len(pkt) < 20 {
		return PathFault{}, false
	}

	var first gopacket.LayerType
	switch pkt[0] >> 4 {
	case 4:
		first = layers.LayerTypeIPv4
	case 6:
		first = layers.LayerTypeIPv6
	default:
		return PathFault{}, false
	}

	outer := gopacket.NewPacket(pkt, first, gopacket.Default)
	udpLayer := outer.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		return PathFault{}, false
	}
	payload := udpLayer.(*layers.UDP).Payload
	if len(payload) == 0 {
		return PathFault{}, false
	}

	var (
		scn  slayers.SCION
		scmp slayers.SCMP
	)

	parser := gopacket.NewDecodingLayerParser(slayers.LayerTypeSCION, &scn, &scmp)
	parser.IgnoreUnsupported = true

	var decoded []gopacket.LayerType
	if err := parser.DecodeLayers(payload, &decoded); err != nil {
		return PathFault{}, false
	}

	foundSCMP := false
	for _, lt := range decoded {
		if lt == slayers.LayerTypeSCMP {
			foundSCMP = true
		}
	}
	if !foundSCMP {
		return PathFault{}, false
	}

	switch scmp.TypeCode.Type() {
	case slayers.SCMPTypeExternalInterfaceDown:
		var m slayers.SCMPExternalInterfaceDown
		if err := m.DecodeFromBytes(scmp.LayerPayload(), gopacket.NilDecodeFeedback); err != nil {
			return PathFault{}, false
		}

		return PathFault{Kind: PathFaultExternalInterfaceDown, IA: m.IA, IfID: m.IfID}, true
	case slayers.SCMPTypeInternalConnectivityDown:
		var m slayers.SCMPInternalConnectivityDown
		if err := m.DecodeFromBytes(scmp.LayerPayload(), gopacket.NilDecodeFeedback); err != nil {
			return PathFault{}, false
		}

		return PathFault{
			Kind:    PathFaultInternalConnectivityDown,
			IA:      m.IA,
			Ingress: m.Ingress,
			Egress:  m.Egress,
		}, true
	}

	return PathFault{}, false
}

// String describes the fault without host addresses.
func (f PathFault) String() string {
	if f.Kind == PathFaultInternalConnectivityDown {
		return fmt.Sprintf("%s ia=%s ingress=%d egress=%d", f.Kind, f.IA, f.Ingress, f.Egress)
	}

	return fmt.Sprintf("%s ia=%s ifid=%d", f.Kind, f.IA, f.IfID)
}

// Matches reports whether the cached path runs over the failed interface(s).
// ExternalInterfaceDown matches paths with an interface (IA, IfID). For
// InternalConnectivityDown a path matches if it contains every non-zero one of the
// interfaces (IA, Ingress) and (IA, Egress); a fault with both zero matches nothing.
func (f PathFault) Matches(cp pathpool.CachedPath) bool {
	if cp.Path == nil {
		return false
	}

	meta := cp.Path.Metadata()
	if meta == nil {
		return false
	}

	has := func(id uint64) bool {
		for _, intf := range meta.Interfaces {
			if intf.IA == f.IA && uint64(intf.ID) == id {
				return true
			}
		}

		return false
	}

	switch f.Kind {
	case PathFaultExternalInterfaceDown:
		return has(f.IfID)
	case PathFaultInternalConnectivityDown:
		if f.Ingress == 0 && f.Egress == 0 {
			return false
		}

		return (f.Ingress == 0 || has(f.Ingress)) && (f.Egress == 0 || has(f.Egress))
	}

	return false
}
