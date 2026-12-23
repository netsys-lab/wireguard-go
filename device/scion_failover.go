package device

import (
	"strings"

	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
)

// FailoverConfig controls whether paths are marked broken after SCMP failure reports.
// The zero value enables SCMP-based marking.
type FailoverConfig struct {
	DisableSCMP bool
}

// ParseFailoverDisable builds a FailoverConfig from the value of SCION_FAILOVER_DISABLE:
// a comma-separated list of detector names; the only known name is "scmp". Case and
// spaces around entries are ignored; unknown entries are ignored silently.
func ParseFailoverDisable(value string) FailoverConfig {
	var cfg FailoverConfig

	for _, item := range strings.Split(value, ",") {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "scmp":
			cfg.DisableSCMP = true
		}
	}

	return cfg
}

// failoverConfig returns the active failover configuration (defaults before InitSCION).
func (device *Device) failoverConfig() FailoverConfig {
	if cfg := device.failover.Load(); cfg != nil {
		return *cfg
	}

	return FailoverConfig{}
}

// handleSCMPPathFault reports whether pkt, the outer IP packet, carries an SCMP
// ExternalInterfaceDown or InternalConnectivityDown message. For such a message it
// also marks the cached paths it names as broken until the next refresh of their IA
// pair replaces the path list, unless SCMP detection is disabled or no path pool is
// published. A message that marks at least one path for the first time is logged
// at info level with its kind, IA and interface. It starts no refresh and does not
// modify the packet.
func (device *Device) handleSCMPPathFault(pkt []byte) bool {
	fault, ok := header_parsing.ExtractSCMPPathFault(pkt)
	if !ok {
		return false
	}

	if device.failoverConfig().DisableSCMP {
		return true
	}

	pool := device.scionPathPool()
	if pool == nil {
		return true
	}

	affected, fresh := pool.MarkBrokenMatching(fault.Matches, pathcache.BlockSourceSCMP)

	device.scionLog.Debugf(scionlog.ComponentPath,
		"[SCION-FAILOVER] SCMP path fault %s affected pairs=%d new=%d",
		fault, len(affected), len(fresh))

	// Only reports that mark a path for the first time are logged. A path stays
	// marked until the next refresh, so this happens at most once per path and
	// refresh; the reports a router sends for every further packet are not logged.
	if len(fresh) > 0 {
		device.scionLog.Infof(scionlog.ComponentPath,
			"[SCION-FAILOVER] SCMP path fault %s: marked paths of %d IA pairs broken "+
				"until the next refresh", fault, len(fresh))
	}

	return true
}

// dropSCMPPathFault reports whether an SCMP path failure report (isFault) for a flow
// of the given class is dropped instead of being delivered. Reports for translated
// and other non-native flows are dropped, because the tunnel switches paths itself
// and the application has no use for them. Native SCION applications get them
// unchanged, as they choose their paths themselves.
func dropSCMPPathFault(isFault bool, class flow.TrafficClass) bool {
	return isFault && class != flow.ClassNativeSCION
}
