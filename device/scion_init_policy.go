package device

import (
	"path/filepath"

	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
)

// initPolicyPaths returns the policy file that the SCION start loads: the
// configured PolicyFile, or else policy.json in the config dir. The start runs
// once per attempt, so a policy.json written during the attempts is found.
func initPolicyPaths(cfg ScionDeviceConfig) []string {
	if cfg.PolicyFile != "" {
		return []string{cfg.PolicyFile}
	}
	return []string{filepath.Join(cfg.ConfigDir, "policy.json")}
}

// applyInitPolicy sets the path policy for the SCION start on tr. A policy
// reload that arrived before the start wins, also when it removed the policy;
// it is used once. Otherwise the policy is loaded from the file of
// initPolicyPaths: a missing file means no policy, and a file that does not
// load is reported as policy error and leaves tr without a policy, so the
// start goes on. InitSCION calls it under ipcMutex, so no reload can come in
// between.
func (device *Device) applyInitPolicy(cfg ScionDeviceConfig, tr *header_parsing.Translator) {
	pathpolicy.SetDebugLogger(func(f string, a ...any) {
		device.scionLog.Debugf(scionlog.ComponentPathEngine, f, a...)
	})

	if p := device.takePendingPolicy(); p != nil {
		if p.engine != nil {
			tr.SetPolicyEngine(p.engine)
		}
		device.setPolicyApplied(p.engine != nil)
		device.scionLog.Infof(scionlog.ComponentInit,
			"SCION path policy: applied the policy reloaded before the start (enabled=%v)",
			p.engine != nil)
		return
	}

	paths := initPolicyPaths(cfg)
	device.scionLog.Infof(scionlog.ComponentInit, "SCION path policy load paths: %v", paths)
	engine, err := pathpolicy.LoadEngineFromPaths(paths...)
	if err != nil {
		device.scionLog.Warnf(scionlog.ComponentInit,
			"SCION path policy load failed, continuing with first-valid path selection: %v", err)
		device.setPolicyLoadError(err, true)
		return
	}
	if engine != nil {
		tr.SetPolicyEngine(engine)
	}
	device.setPolicyApplied(engine != nil)
}
