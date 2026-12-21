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

type SelectionReason string

const (
	ReasonPrimary         SelectionReason = "PRIMARY"
	ReasonFailover        SelectionReason = "FAILOVER"
	ReasonBlockedFallback SelectionReason = "BLOCKED"
)

// Decision records the outcome of policy evaluation for a flow/packet.
type Decision struct {
	PolicyName       string
	ActivePolicyName string
	SelectionReason  SelectionReason
	FailoverChain    []string
	MatcherIndex     int
}

// SelectPaths applies the full policy pipeline to a set of cached paths.
// Returns the filtered and sorted paths.
func (e *Engine) SelectPaths(info PacketInfo, paths []pathpool.CachedPath) []pathpool.CachedPath {
	selected, _ := e.SelectPathsWithDecision(info, paths)
	return selected
}

// SelectPathsWithDecision applies the policy pipeline and returns both the resulting
// paths and detailed decision metadata (matched policy, failover chain, reason).
func (e *Engine) SelectPathsWithDecision(info PacketInfo, paths []pathpool.CachedPath) ([]pathpool.CachedPath, Decision) {
	if e == nil || len(paths) == 0 {
		return paths, Decision{SelectionReason: ReasonPrimary, MatcherIndex: -1}
	}

	policyName, matcherIdx := MatchPacketWithIndex(e.file.Matchers, info)

	logf("[PATHPOLICY] packet matched policy=%q (matcherIdx=%d, src=%s dst=%s proto=%s dscp=%d)",
		policyName, matcherIdx, info.SrcIA, info.DstIA, info.Protocol, info.DSCP)

	return e.applyPolicyChainWithDecision(policyName, matcherIdx, paths)
}

func (e *Engine) applyPolicyChain(policyName string, paths []pathpool.CachedPath) []pathpool.CachedPath {
	selected, _ := e.applyPolicyChainWithDecision(policyName, -1, paths)
	return selected
}

func (e *Engine) applyPolicyChainWithDecision(policyName string, matcherIdx int, paths []pathpool.CachedPath) ([]pathpool.CachedPath, Decision) {
	visited := map[string]bool{}
	currentPolicy := policyName
	var failoverChain []string
	isFailover := false

	for {
		if visited[currentPolicy] {
			logf("[PATHPOLICY] failover loop detected at policy=%q, returning all paths", currentPolicy)
			return paths, Decision{
				PolicyName:       policyName,
				ActivePolicyName: currentPolicy,
				SelectionReason:  ReasonPrimary,
				FailoverChain:    failoverChain,
				MatcherIndex:     matcherIdx,
			}
		}
		visited[currentPolicy] = true

		rp, ok := e.resolved[currentPolicy]
		if !ok {
			logf("[PATHPOLICY] policy %q not found, returning all paths", currentPolicy)
			return paths, Decision{
				PolicyName:       policyName,
				ActivePolicyName: currentPolicy,
				SelectionReason:  ReasonPrimary,
				FailoverChain:    failoverChain,
				MatcherIndex:     matcherIdx,
			}
		}

		filtered := FilterPaths(rp, paths)

		logf("[PATHPOLICY] policy=%q filtered: %d -> %d paths",
			currentPolicy, len(paths), len(filtered))

		if len(filtered) > 0 {
			sorted := SortPaths(rp.Ordering, filtered)
			reason := ReasonPrimary
			if isFailover {
				reason = ReasonFailover
			}
			return sorted, Decision{
				PolicyName:       policyName,
				ActivePolicyName: currentPolicy,
				SelectionReason:  reason,
				FailoverChain:    failoverChain,
				MatcherIndex:     matcherIdx,
			}
		}

		if rp.Failover == "" {
			logf("[PATHPOLICY] policy=%q yielded 0 paths, no failover (fail-closed / blocked)", currentPolicy)
			return nil, Decision{
				PolicyName:       policyName,
				ActivePolicyName: currentPolicy,
				SelectionReason:  ReasonBlockedFallback,
				FailoverChain:    failoverChain,
				MatcherIndex:     matcherIdx,
			}
		}

		logf("[PATHPOLICY] policy=%q yielded 0 paths, failover to %q",
			currentPolicy, rp.Failover)
		failoverChain = append(failoverChain, rp.Failover)
		currentPolicy = rp.Failover
		isFailover = true
	}
}
