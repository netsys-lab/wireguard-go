package device

import (
	"net"
	"net/netip"

	"github.com/scionproto/scion/pkg/addr"
	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
)

// FlowPathsState tells the frontend whether paths for a flow are available
// ("ready"), still being fetched ("pending"), absent ("empty") or failed ("error").
type FlowPathsState string

const (
	FlowPathsReady   FlowPathsState = "ready"
	FlowPathsPending FlowPathsState = "pending"
	FlowPathsEmpty   FlowPathsState = "empty"
	FlowPathsError   FlowPathsState = "error"
)

// OverrideState describes a manual path override for a flow: "inactive" (none),
// "active" (override is the effective path) or "stale" (override fingerprint
// no longer among the selectable paths).
type OverrideState string

const (
	OverrideInactive OverrideState = "inactive"
	OverrideActive   OverrideState = "active"
	OverrideStale    OverrideState = "stale"
)

// PolicyMode describes which path policy was applied when listing paths.
type PolicyMode string

const (
	PolicyNone       PolicyMode = "none"
	PolicyDefault    PolicyMode = "default"
	PolicyConfigured PolicyMode = "configured"
	PolicyFailover   PolicyMode = "failover"
	PolicyBlocked    PolicyMode = "blocked"
)

// FlowPathDTO is the JSON form of one SCION path offered for a flow. Fingerprint
// identifies the path (hash over its interface sequence, see
// pathpool.WrapSnetPath) and is used by the frontend to request an override.
type FlowPathDTO struct {
	Fingerprint string   `json:"fingerprint"`
	Display     string   `json:"display,omitempty"`
	NextHop     string   `json:"nextHop,omitempty"`
	Expiry      string   `json:"expiry,omitempty"`
	MTU         *uint16  `json:"mtu,omitempty"`
	Interfaces  []string `json:"interfaces,omitempty"`

	LatencyMicros []int64  `json:"latencyMicros,omitempty"`
	BandwidthKbps []uint64 `json:"bandwidthKbps,omitempty"`
	Geo           []GeoDTO `json:"geo,omitempty"`
	LinkType      []string `json:"linkType,omitempty"`
	InternalHops  []uint32 `json:"internalHops,omitempty"`
	Notes         []string `json:"notes,omitempty"`

	TotalLatencyMicros *int64  `json:"totalLatencyMicros,omitempty"`
	LatencyComplete    *bool   `json:"latencyComplete,omitempty"`
	BottleneckKbps     *uint64 `json:"bottleneckKbps,omitempty"`
	BandwidthComplete  *bool   `json:"bandwidthComplete,omitempty"`
	InterAsLinks       int     `json:"interAsLinks"`

	// BrokenSince (RFC 3339) and BlockReason are set while the path is marked broken
	// after a router reported a failure; the mark lasts until the next path refresh.
	// BlockReason is scmp.
	BrokenSince string `json:"brokenSince,omitempty"`
	BlockReason string `json:"blockReason,omitempty"`
}

// GeoDTO is the geographic location of one hop from the path metadata.
type GeoDTO struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	Address   string  `json:"address,omitempty"`
}

// FlowPathsResult is the JSON response of wgGetFlowPaths: the selectable paths
// of one SCION flow plus policy and override state. PolicyFallbackApplied is
// true only after a failover (PolicyMode "failover"); a blocked flow is not a
// fallback. ActivePolicyName names the failover policy in use (mode
// "failover") or, for a blocked flow, the last policy that was tried; it is
// empty otherwise. PolicySource is "app" if the matcher that chose the policy
// has an app condition (app_match) the app's answer fulfilled, else empty.
// PolicyBlockReason is set exactly when PolicyMode is "blocked": "no_path" if
// the policy allows no path, "waiting_for_app" while the flow waits for the
// app's answer (then State is "pending" and there are no paths). Selector is
// the selector of the policy that applies ("first", "highest_bandwidth" or
// "random"); empty without a policy and for a blocked flow.
// SelectorFingerprint is the path of the flow, which the selector chose; it
// equals EffectiveFingerprint unless a manual override replaces it, and is
// empty for a blocked flow.
type FlowPathsResult struct {
	FlowID                uint64         `json:"flowId"`
	State                 FlowPathsState `json:"state"`
	Paths                 []FlowPathDTO  `json:"paths"`
	Error                 string         `json:"error,omitempty"`
	PolicyName            string         `json:"policyName,omitempty"`
	PolicyMode            PolicyMode     `json:"policyMode"`
	PolicyFallbackApplied bool           `json:"policyFallbackApplied"`
	ActivePolicyName      string         `json:"activePolicyName,omitempty"`
	PolicySource          string         `json:"policySource,omitempty"`
	PolicyBlockReason     string         `json:"policyBlockReason,omitempty"`
	Selector              string         `json:"selector,omitempty"`
	SelectorFingerprint   string         `json:"selectorFingerprint,omitempty"`

	OverrideState        OverrideState `json:"overrideState"`
	OverrideFingerprint  string        `json:"overrideFingerprint,omitempty"`
	EffectiveFingerprint string        `json:"effectiveFingerprint,omitempty"`
}

// Values of FlowPathsResult.PolicySource and PolicyBlockReason.
const (
	PolicySourceApp          = "app"
	BlockReasonNoPath        = "no_path"
	BlockReasonWaitingForApp = "waiting_for_app"
)

// SCIONEgressState remembers the SCION source and destination IA of a flow so
// the path list for that flow can later be looked up in the path pool.
type SCIONEgressState struct {
	FlowID flow.ID
	SrcIA  addr.IA
	DstIA  addr.IA
}

// rememberSCIONEgress stores the IA pair for a SCION flow (first writer wins;
// conflicting later values are only logged). Used by SCIONPathsForFlow.
func (device *Device) rememberSCIONEgress(flowID flow.ID, srcIA, dstIA addr.IA) {
	device.scionFlowMu.Lock()
	defer device.scionFlowMu.Unlock()

	if device.scionFlowStates == nil {
		device.scionFlowStates = make(map[flow.ID]SCIONEgressState)
	}

	if existing, ok := device.scionFlowStates[flowID]; ok {
		if existing.SrcIA == srcIA && existing.DstIA == dstIA {
			return
		}
		if device.scionLog != nil {
			device.scionLog.Debugf(scionlog.ComponentFlow,
				"[SCION-FLOW] flowID=%d conflicting IA: existing=%s->%s new=%s->%s preserving first",
				flowID, existing.SrcIA, existing.DstIA, srcIA, dstIA)
		}
		return
	}

	device.scionFlowStates[flowID] = SCIONEgressState{
		FlowID: flowID,
		SrcIA:  srcIA,
		DstIA:  dstIA,
	}
}

// translateMappedEgress translates the outbound IPv6 packet pkt to a
// SCION-mapped destination with tr (see ReadOutboundPacketForFlow), with the
// manual override overrideFP, the app's answer for the flow flowID, the path
// of the flow from its previous choice (only if the same policy engine is
// still loaded) and the flow's path from its last full path choice, which
// the packet takes while it is valid. It remembers how the path was chosen
// and the flow's path; with flowID 0 the flow is looked up from the packet.
// It returns the translated packet, or pkt and the error.
func (device *Device) translateMappedEgress(tr *header_parsing.Translator, pkt []byte,
	dstIP, srcIP net.IP, hostPort int, flowID flow.ID, overrideFP string,
) ([]byte, error) {
	if flowID == 0 {
		flowID, _ = device.flowIDForPacket(pkt)
	}
	fc := header_parsing.FlowContext{
		OverrideFP: overrideFP,
		AppMatches: device.flowAppMatches(flowID),
	}
	prevChoice, prevPath, hasChoice, hasPath := device.flowPathState(flowID)
	// The flow keeps its path while the policy that chose it is loaded; a
	// new policy chooses again.
	if hasChoice && prevChoice.Engine == tr.PolicyEngine() {
		fc.SelectorFingerprint = prevChoice.SelectorFingerprint
	}
	if hasPath {
		fc.Path = &prevPath
	}
	newpkt, fp, err := tr.ReadOutboundPacketForFlow(pkt, dstIP, srcIP, hostPort, true, fc)
	if fp.Choice.Decided {
		device.rememberPathChoice(flowID, fp.Choice)
		if !hasPath || !prevPath.Same(fp) {
			device.rememberFlowPath(flowID, fp)
		}
	}
	return newpkt, err
}

// flowPathState returns the latest path choice of flowID and the flow's path
// from its last full path choice, each with whether it exists.
func (device *Device) flowPathState(flowID flow.ID) (choice header_parsing.PathChoice,
	fp header_parsing.FlowPath, hasChoice, hasPath bool,
) {
	if flowID == 0 {
		return choice, fp, false, false
	}
	device.scionFlowMu.RLock()
	defer device.scionFlowMu.RUnlock()
	choice, hasChoice = device.scionPathChoices[flowID]
	fp, hasPath = device.scionFlowPaths[flowID]
	return choice, fp, hasChoice, hasPath
}

// rememberFlowPath stores fp as the path of flowID from its last full path
// choice; flow ID 0 is ignored.
func (device *Device) rememberFlowPath(flowID flow.ID, fp header_parsing.FlowPath) {
	if flowID == 0 {
		return
	}
	device.scionFlowMu.Lock()
	defer device.scionFlowMu.Unlock()
	if device.scionFlowPaths == nil {
		device.scionFlowPaths = make(map[flow.ID]header_parsing.FlowPath)
	}
	device.scionFlowPaths[flowID] = fp
}

// rememberPathChoice stores choice as the latest path choice of the data path
// for flowID, which SCIONPathsForFlow shows. Flow ID 0 and choices that were
// not decided are ignored; an unchanged choice is not written again. When the
// flow moves to a failover policy or is blocked, a warning is logged once
// (see warnPolicyState).
func (device *Device) rememberPathChoice(flowID flow.ID, choice header_parsing.PathChoice) {
	if flowID == 0 || !choice.Decided {
		return
	}
	device.scionFlowMu.RLock()
	prev, ok := device.scionPathChoices[flowID]
	device.scionFlowMu.RUnlock()
	if ok && prev == choice {
		return
	}

	device.scionFlowMu.Lock()
	if device.scionPathChoices == nil {
		device.scionPathChoices = make(map[flow.ID]header_parsing.PathChoice)
	}
	device.scionPathChoices[flowID] = choice
	device.scionFlowMu.Unlock()

	if ok && prev.Decision.SelectionReason == choice.Decision.SelectionReason &&
		prev.Decision.ActivePolicyName == choice.Decision.ActivePolicyName {
		return
	}
	device.warnPolicyState(flowID, choice.Decision)
}

// warnPolicyState logs a warning if the decision d puts the flow on its
// failover policy or blocks it; other decisions are not logged.
func (device *Device) warnPolicyState(flowID flow.ID, d pathpolicy.Decision) {
	if device.scionLog == nil {
		return
	}
	var dst addr.IA
	if state, ok := device.getSCIONEgress(flowID); ok {
		dst = state.DstIA
	}
	switch d.SelectionReason {
	case pathpolicy.ReasonFailover:
		device.scionLog.Warnf(scionlog.ComponentPathEngine,
			"[PATHPOLICY] flow=%d dst=%s policy=%q allows no path, using failover policy %q",
			flowID, dst, d.PolicyName, d.ActivePolicyName)
	case pathpolicy.ReasonBlockedFallback:
		device.scionLog.Warnf(scionlog.ComponentPathEngine,
			"[PATHPOLICY] flow=%d dst=%s blocked: policy=%q allows no path (last tried %q), "+
				"packets are dropped", flowID, dst, d.PolicyName, d.ActivePolicyName)
	}
}

// pathChoice returns the latest path choice of the data path for flowID.
func (device *Device) pathChoice(flowID flow.ID) (header_parsing.PathChoice, bool) {
	device.scionFlowMu.RLock()
	defer device.scionFlowMu.RUnlock()

	choice, ok := device.scionPathChoices[flowID]
	return choice, ok
}

// getSCIONEgress returns the IA pair stored for a flow, if any.
func (device *Device) getSCIONEgress(flowID flow.ID) (SCIONEgressState, bool) {
	device.scionFlowMu.RLock()
	defer device.scionFlowMu.RUnlock()

	state, ok := device.scionFlowStates[flowID]
	return state, ok
}

// SCIONFlowKey is the canonical identity of a SCION TCP/UDP flow as it
// appears on the wire. It uses the actual SCION hosts/ports/IA written by
// TranslateEgress, not the original fd42 addresses.
type SCIONFlowKey struct {
	Protocol uint8
	IA_A     addr.IA
	HostA    netip.Addr
	PortA    uint16
	IA_B     addr.IA
	HostB    netip.Addr
	PortB    uint16
}

// scionEndpoint is one side of a SCION flow on the wire (IA + host + port).
type scionEndpoint struct {
	IA   addr.IA
	Host netip.Addr
	Port uint16
}

// less orders SCION endpoints by IA, then host, then port (for canonical keys).
func (e scionEndpoint) less(o scionEndpoint) bool {
	if e.IA != o.IA {
		return e.IA < o.IA
	}
	if c := e.Host.Compare(o.Host); c != 0 {
		return c < 0
	}
	return e.Port < o.Port
}

// makeSCIONFlowKey builds the canonical SCIONFlowKey: both endpoints are sorted
// so that egress (src->dst) and the ingress reply (dst->src) produce the same key.
func makeSCIONFlowKey(proto uint8, ia1 addr.IA, host1 netip.Addr, port1 uint16, ia2 addr.IA, host2 netip.Addr, port2 uint16) SCIONFlowKey {
	ep1 := scionEndpoint{IA: ia1, Host: host1, Port: port1}
	ep2 := scionEndpoint{IA: ia2, Host: host2, Port: port2}
	if ep2.less(ep1) {
		ep1, ep2 = ep2, ep1
	}
	return SCIONFlowKey{
		Protocol: proto,
		IA_A:     ep1.IA,
		HostA:    ep1.Host,
		PortA:    ep1.Port,
		IA_B:     ep2.IA,
		HostB:    ep2.Host,
		PortB:    ep2.Port,
	}
}

// rememberSCIONFlow registers the SCION wire tuple of a TCP/UDP flow in
// scionFlowIndex so that inbound SCION packets can be matched back to the flow
// (lookupSCIONFlow). A key can map to several flow IDs; this is logged as
// AMBIGUOUS and makes later lookups fail with SCIONLookupAmbiguous.
func (device *Device) rememberSCIONFlow(flowID flow.ID, proto uint8, srcIA, dstIA addr.IA, srcHost, dstHost netip.Addr, srcPort, dstPort uint16) {
	if proto != flow.ProtocolTCP && proto != flow.ProtocolUDP {
		return
	}
	if !srcHost.IsValid() || !dstHost.IsValid() {
		return
	}
	key := makeSCIONFlowKey(proto, srcIA, srcHost, srcPort, dstIA, dstHost, dstPort)
	device.scionFlowMu.Lock()
	defer device.scionFlowMu.Unlock()
	if device.scionFlowIndex == nil {
		device.scionFlowIndex = make(map[SCIONFlowKey]map[flow.ID]struct{})
	}
	set, ok := device.scionFlowIndex[key]
	if !ok {
		set = make(map[flow.ID]struct{})
		device.scionFlowIndex[key] = set
	}
	if _, exists := set[flowID]; exists {
		return
	}
	set[flowID] = struct{}{}
	if device.scionLog != nil {
		if len(set) == 1 {
			device.scionLog.Debugf(scionlog.ComponentFlow,
				"[SCION-FLOW] register flow=%d class=%s scion=%s,%s:%d -> %s,%s:%d",
				flowID, trafficClassString(proto, flowID, device), srcIA, srcHost.String(), srcPort, dstIA, dstHost.String(), dstPort)
		} else {
			device.scionLog.Debugf(scionlog.ComponentFlow,
				"[SCION-FLOW] AMBIGUOUS key proto=%d %s,%s:%d <-> %s,%s:%d matches=%d newFlow=%d",
				proto, key.IA_A, key.HostA.String(), key.PortA, key.IA_B, key.HostB.String(), key.PortB, len(set), flowID)
		}
	}
}

// trafficClassString returns "plain", "mapped", "native" or "unclassified" for a
// flow ID (log helper; proto is unused).
func trafficClassString(proto uint8, flowID flow.ID, device *Device) string {
	if snap, ok := device.flowManager.GetByID(flowID); ok {
		switch snap.TrafficClass {
		case flow.ClassPlainIP:
			return "plain"
		case flow.ClassMappedSCION:
			return "mapped"
		case flow.ClassNativeSCION:
			return "native"
		default:
			return "unclassified"
		}
	}
	return "unknown"
}

// SCIONLookupResult is the outcome of an ingress flow lookup: no entry (Miss),
// exactly one flow (Hit) or more than one flow for the same key (Ambiguous).
type SCIONLookupResult int

const (
	SCIONLookupMiss SCIONLookupResult = iota
	SCIONLookupHit
	SCIONLookupAmbiguous
)

// lookupSCIONFlow resolves the SCION wire tuple of an inbound TCP/UDP packet to
// the flow created on egress. Only TCP/UDP with valid hosts are considered.
// Returns Miss, Ambiguous (more than one flow) or Hit plus the flow snapshot.
func (device *Device) lookupSCIONFlow(proto uint8, srcIA, dstIA addr.IA, srcHost, dstHost netip.Addr, srcPort, dstPort uint16) (flow.Snapshot, SCIONLookupResult) {
	if proto != flow.ProtocolTCP && proto != flow.ProtocolUDP {
		return flow.Snapshot{}, SCIONLookupMiss
	}
	if !srcHost.IsValid() || !dstHost.IsValid() {
		return flow.Snapshot{}, SCIONLookupMiss
	}
	key := makeSCIONFlowKey(proto, srcIA, srcHost, srcPort, dstIA, dstHost, dstPort)
	device.scionFlowMu.RLock()
	set, ok := device.scionFlowIndex[key]
	var id flow.ID
	var n int
	if ok {
		n = len(set)
		for k := range set {
			id = k
			break
		}
	}
	device.scionFlowMu.RUnlock()
	if !ok || n == 0 {
		return flow.Snapshot{}, SCIONLookupMiss
	}
	if n > 1 {
		return flow.Snapshot{}, SCIONLookupAmbiguous
	}
	snap, ok := device.flowManager.GetByID(id)
	if !ok {
		return flow.Snapshot{}, SCIONLookupMiss
	}
	return snap, SCIONLookupHit
}

const (
	SCMPFamilyEcho       = header_parsing.SCMPFamilyEcho
	SCMPFamilyTraceroute = header_parsing.SCMPFamilyTraceroute
)

// SCMPInfoKey identifies an SCMP echo/traceroute exchange by family, local IA,
// local host, identifier and sequence number. Because the sequence number is
// part of the key, every single echo request registers its own entry.
type SCMPInfoKey struct {
	Family     header_parsing.SCMPInfoFamily
	LocalIA    addr.IA
	LocalHost  netip.Addr
	Identifier uint16
	Sequence   uint16
}

// rememberSCMPInfo registers an outgoing SCMP echo/traceroute request in
// scmpInfoIndex so the reply can be matched back to the flow (lookupSCMPInfo).
// The newest request owns the key: if other flows registered the same family,
// local address, identifier and sequence number before, they are replaced.
// Translated pings all carry the same SCMP identifier, so a new ping process
// reuses the sequence numbers of earlier ones; keeping the old flows would make
// every such reply ambiguous and drop it.
func (device *Device) rememberSCMPInfo(flowID flow.ID, family header_parsing.SCMPInfoFamily, localIA addr.IA, localHost netip.Addr, identifier, sequence uint16) {
	if !localHost.IsValid() {
		return
	}
	key := SCMPInfoKey{Family: family, LocalIA: localIA, LocalHost: localHost, Identifier: identifier, Sequence: sequence}
	device.scionFlowMu.Lock()
	defer device.scionFlowMu.Unlock()
	if device.scmpInfoIndex == nil {
		device.scmpInfoIndex = make(map[SCMPInfoKey]map[flow.ID]struct{})
	}
	set, ok := device.scmpInfoIndex[key]
	if ok {
		if _, exists := set[flowID]; exists && len(set) == 1 {
			return
		}
	}
	device.scmpInfoIndex[key] = map[flow.ID]struct{}{flowID: {}}
	if device.scionLog != nil {
		if len(set) == 0 {
			device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] register flow=%d class=%s proto=SCMP family=%d id=%d seq=%d local=%s,%s", flowID, trafficClassStringForFlow(flowID, device), family, identifier, sequence, localIA, localHost.String())
		} else {
			device.scionLog.Debugf(scionlog.ComponentFlow,
				"[SCION-FLOW] replace SCMP key family=%d local=%s,%s id=%d seq=%d "+
					"flow=%d previous=%d",
				family, localIA, localHost.String(), identifier, sequence, flowID, len(set))
		}
	}
}

// trafficClassStringForFlow returns "plain", "mapped", "native" or
// "unclassified" for a flow ID (log helper).
func trafficClassStringForFlow(flowID flow.ID, device *Device) string {
	if snap, ok := device.flowManager.GetByID(flowID); ok {
		switch snap.TrafficClass {
		case flow.ClassPlainIP:
			return "plain"
		case flow.ClassMappedSCION:
			return "mapped"
		case flow.ClassNativeSCION:
			return "native"
		default:
			return "unclassified"
		}
	}
	return "unknown"
}

// lookupSCMPInfo resolves an inbound SCMP echo/traceroute reply to the flow of
// the original request. Returns Miss, Ambiguous or Hit plus the flow snapshot.
// Because rememberSCMPInfo keeps only the newest flow per key, Ambiguous only
// occurs if the index was filled some other way.
func (device *Device) lookupSCMPInfo(family header_parsing.SCMPInfoFamily, localIA addr.IA, localHost netip.Addr, identifier, sequence uint16) (flow.Snapshot, SCIONLookupResult) {
	if !localHost.IsValid() {
		return flow.Snapshot{}, SCIONLookupMiss
	}
	key := SCMPInfoKey{Family: family, LocalIA: localIA, LocalHost: localHost, Identifier: identifier, Sequence: sequence}
	device.scionFlowMu.RLock()
	set, ok := device.scmpInfoIndex[key]
	var id flow.ID
	var n int
	if ok {
		n = len(set)
		for k := range set {
			id = k
			break
		}
	}
	device.scionFlowMu.RUnlock()
	if !ok || n == 0 {
		return flow.Snapshot{}, SCIONLookupMiss
	}
	if n > 1 {
		return flow.Snapshot{}, SCIONLookupAmbiguous
	}
	snap, ok := device.flowManager.GetByID(id)
	if !ok {
		return flow.Snapshot{}, SCIONLookupMiss
	}
	return snap, SCIONLookupHit
}
