package device

import (
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
)

// DefaultBlockDuration is how long a failed path stays blocked if
// FailoverConfig.BlockDuration is zero.
const DefaultBlockDuration = 60 * time.Second

// FailoverConfig controls path blocking after SCMP failure reports and the block
// duration. The zero value enables SCMP-based blocking and uses DefaultBlockDuration.
type FailoverConfig struct {
	DisableSCMP bool
	// BlockDuration is how long a detected path stays blocked; zero means 60 s.
	BlockDuration time.Duration
}

// blockDuration returns BlockDuration, or DefaultBlockDuration if it is not positive.
func (c FailoverConfig) blockDuration() time.Duration {
	if c.BlockDuration <= 0 {
		return DefaultBlockDuration
	}

	return c.BlockDuration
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

// handleSCMPPathFault blocks the cached paths named by an SCMP ExternalInterfaceDown or
// InternalConnectivityDown message for the configured block duration. pkt is the outer
// IP packet. It does nothing if SCMP detection is disabled, no path pool is published
// or pkt carries no such message. The packet is not modified.
func (device *Device) handleSCMPPathFault(pkt []byte) {
	cfg := device.failoverConfig()
	if cfg.DisableSCMP {
		return
	}

	pool := device.scionPathPool()
	if pool == nil {
		return
	}

	fault, ok := header_parsing.ExtractSCMPPathFault(pkt)
	if !ok {
		return
	}

	pairs := pool.BlockMatching(fault.Matches, time.Now().Add(cfg.blockDuration()),
		pathcache.BlockSourceSCMP)

	device.scionLog.Debugf(scionlog.ComponentPath,
		"[SCION-FAILOVER] SCMP path fault %s affected pairs=%d", fault, len(pairs))

	if len(pairs) == 0 {
		return
	}

	if ok, _ := device.scionErrThrottle.Allow("failover/scmp-path-fault"); ok {
		device.scionLog.Infof(scionlog.ComponentPath,
			"[SCION-FAILOVER] SCMP path fault %s: blocked matching paths for %s",
			fault, cfg.blockDuration())
	}
}
