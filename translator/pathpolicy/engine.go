package pathpolicy

import (
	"fmt"
	"os"

	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// Engine is the top-level path policy engine. It holds a parsed and resolved
// policy file and provides the SelectPaths entry point for the translator.
type Engine struct {
	file     *PolicyFile
	resolved map[string]*ResolvedPolicy
}

// NewEngine creates a policy engine from a parsed PolicyFile.
// It resolves all policy inheritance chains at construction time.
func NewEngine(pf *PolicyFile) (*Engine, error) {
	resolved, err := pf.ResolvePolicies()
	if err != nil {
		return nil, fmt.Errorf("resolve policies: %w", err)
	}

	return &Engine{
		file:     pf,
		resolved: resolved,
	}, nil
}

// LoadEngine loads a policy file from disk and creates an Engine.
func LoadEngine(path string) (*Engine, error) {
	pf, err := LoadPolicyFile(path)
	if err != nil {
		return nil, fmt.Errorf("load policy engine: %w", err)
	}
	return NewEngine(pf)
}

// LoadEngineFromPaths tries to load a policy engine from the given paths
// in order. Returns the first successfully loaded engine.
// Returns nil (no engine, no error) if no policy file exists at any path.
func LoadEngineFromPaths(paths ...string) (*Engine, error) {
	for _, p := range paths {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			continue
		}

		engine, err := LoadEngine(p)
		if err != nil {
			return nil, fmt.Errorf("load policy from %s: %w", p, err)
		}

		logf("[PATHPOLICY] loaded policy from %s (%d matchers, %d policies)",
			p, len(engine.file.Matchers), len(engine.file.Policies))
		return engine, nil
	}

	return nil, nil
}

// Matchers returns the list of matchers from the loaded policy file.
// Used by the device layer for policy-aware path display.
func (e *Engine) Matchers() []Matcher {
	if e == nil || e.file == nil {
		return nil
	}
	return e.file.Matchers
}

// SelectionReason says why a decision ended with its paths.
type SelectionReason string

const (
	// ReasonPrimary: the policy chosen by the matchers left at least one path.
	ReasonPrimary SelectionReason = "PRIMARY"
	// ReasonFailover: the chosen policy left no path, its failover policy did.
	ReasonFailover SelectionReason = "FAILOVER"
	// ReasonBlockedFallback: no path is allowed; the flow is blocked.
	ReasonBlockedFallback SelectionReason = "BLOCKED"
)

// Decision records the outcome of policy evaluation for a flow/packet.
type Decision struct {
	// PolicyName is the policy the matchers chose ("default" if none matched).
	PolicyName string
	// ActivePolicyName is the policy whose paths apply: PolicyName, or its
	// failover policy once that was tried (also when the flow is blocked).
	ActivePolicyName string
	SelectionReason  SelectionReason
	// MatcherIndex is the index of the matching matcher, -1 if none matched.
	MatcherIndex int
	// FromApp is true if the matching matcher has an app condition
	// (app_match), so the policy was chosen with the app's answer.
	FromApp bool
	// Selector is the selector of the active policy, which chooses the path
	// of the flow among the allowed paths (see ChoosePath); empty for the
	// first path and for a blocked flow.
	Selector string
}

// SelectPaths applies the full policy pipeline to a set of cached paths.
// Returns the filtered and sorted paths.
func (e *Engine) SelectPaths(info PacketInfo, paths []pathpool.CachedPath) []pathpool.CachedPath {
	selected, _ := e.SelectPathsWithDecision(info, paths)
	return selected
}

// SelectPathsWithDecision chooses the policy for info with the matchers and
// applies it to paths (see applyPolicyWithFailover). It returns the allowed
// paths in the policy's order, none if the flow is blocked, and the decision;
// Decision.FromApp tells whether the matching matcher has an app condition,
// Decision.Selector is the selector of the active policy.
// A nil engine or an empty path list returns paths unchanged.
func (e *Engine) SelectPathsWithDecision(info PacketInfo, paths []pathpool.CachedPath) ([]pathpool.CachedPath, Decision) {
	if e == nil || len(paths) == 0 {
		return paths, Decision{SelectionReason: ReasonPrimary, MatcherIndex: -1}
	}

	policyName, matcherIdx := MatchPacketWithIndex(e.file.Matchers, info)

	logf("[PATHPOLICY] packet matched policy=%q (matcherIdx=%d, src=%s dst=%s proto=%s dscp=%d)",
		policyName, matcherIdx, info.SrcIA, info.DstIA, info.Protocol, info.DSCP)

	selected, d := e.applyPolicyWithFailover(policyName, matcherIdx, paths)
	d.FromApp = matcherIdx >= 0 && e.file.Matchers[matcherIdx].AppMatch != ""
	if rp := e.resolved[d.ActivePolicyName]; rp != nil && len(selected) > 0 {
		d.Selector = rp.Selector
	}
	return selected, d
}

// PathsForPolicy returns the paths the named policy allows, in its order,
// without matchers and without failover. It returns nil for a nil engine, an
// unknown policy, or if the policy allows none of the paths.
func (e *Engine) PathsForPolicy(name string, paths []pathpool.CachedPath) []pathpool.CachedPath {
	if e == nil {
		return nil
	}
	selected, _ := e.applyPolicy(name, paths)
	return selected
}

// applyPolicyWithFailover applies the named policy to paths. If it leaves no
// path, the policy's failover policy is applied once; the failover policy's
// own failover policy is not followed. The flow is blocked (no paths, reason
// BLOCKED) if neither leaves a path, if no failover policy is set, or if a
// policy name is unknown.
func (e *Engine) applyPolicyWithFailover(policyName string, matcherIdx int,
	paths []pathpool.CachedPath,
) ([]pathpool.CachedPath, Decision) {
	d := Decision{
		PolicyName:       policyName,
		ActivePolicyName: policyName,
		SelectionReason:  ReasonPrimary,
		MatcherIndex:     matcherIdx,
	}

	selected, known := e.applyPolicy(policyName, paths)
	if len(selected) > 0 {
		return selected, d
	}
	failover := ""
	if known {
		failover = e.resolved[policyName].Failover
	}
	if failover == "" {
		logf("[PATHPOLICY] policy=%q yielded 0 paths, no failover (blocked)", policyName)
		d.SelectionReason = ReasonBlockedFallback
		return nil, d
	}

	logf("[PATHPOLICY] policy=%q yielded 0 paths, failover to %q", policyName, failover)
	d.ActivePolicyName = failover
	if selected, _ = e.applyPolicy(failover, paths); len(selected) > 0 {
		d.SelectionReason = ReasonFailover
		return selected, d
	}
	logf("[PATHPOLICY] failover policy=%q yielded 0 paths too (blocked, its own failover is not used)",
		failover)
	d.SelectionReason = ReasonBlockedFallback
	return nil, d
}

// applyPolicy filters paths with the named policy and sorts the rest by its
// ordering. known is false, and no path is returned, if the policy is unknown.
func (e *Engine) applyPolicy(name string, paths []pathpool.CachedPath) (
	selected []pathpool.CachedPath, known bool,
) {
	rp, ok := e.resolved[name]
	if !ok {
		logf("[PATHPOLICY] policy %q not found, no path allowed", name)
		return nil, false
	}
	filtered := FilterPaths(rp, paths)
	logf("[PATHPOLICY] policy=%q filtered: %d -> %d paths", name, len(paths), len(filtered))
	if len(filtered) == 0 {
		return nil, true
	}
	return SortPaths(rp.Ordering, filtered), true
}
