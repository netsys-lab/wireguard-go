package pathpolicy

import (
	"testing"

	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// failoverRulePaths returns two paths from 1-64512: one directly into ISD 3
// and one through ISD 2.
func failoverRulePaths() []pathpool.CachedPath {
	return []pathpool.CachedPath{
		aclTestPath("direct", "1-64512#12", "3-64531#62"),
		viaISD2Path(),
	}
}

// engineFromJSON loads a policy file the way a reload does.
func engineFromJSON(t *testing.T, data string) *Engine {
	t.Helper()
	pf, err := ParsePolicyFile([]byte(data))
	if err != nil {
		t.Fatalf("load %s: %v", data, err)
	}
	e, err := NewEngine(pf)
	if err != nil {
		t.Fatalf("engine for %s: %v", data, err)
	}
	return e
}

// engineWithoutChecks builds an engine from policies the loader would reject
// (failover loops, unknown names), to cover the engine's own safeguards.
func engineWithoutChecks(t *testing.T, matcherPolicy string, policies map[string]*Policy,
	order ...string,
) *Engine {
	t.Helper()
	pf := &PolicyFile{
		Matchers:    []Matcher{{PolicyName: matcherPolicy}},
		Policies:    policies,
		policyOrder: order,
	}
	e, err := NewEngine(pf)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return e
}

// TestFailoverRule checks the failover rule: a policy that leaves no path
// hands over to its failover policy once; without a failover policy, when the
// failover policy leaves no path either, or when a policy is unknown, the flow
// is blocked and gets no path.
func TestFailoverRule(t *testing.T) {
	const none = `"acl": ["+ 5", "-"]`  // no test path crosses ISD 5
	const none2 = `"acl": ["+ 6", "-"]` // nor ISD 6
	const noISD2 = `"acl": ["- 2", "+"]`

	tests := []struct {
		name       string
		engine     func(t *testing.T) *Engine
		wantReason SelectionReason
		wantActive string
		wantPaths  string
	}{
		{
			name: "policy finds paths",
			engine: func(t *testing.T) *Engine {
				return engineFromJSON(t, `{"matchers": [{"policy": "a"}],
					"policies": {"a": {`+noISD2+`}}}`)
			},
			wantReason: ReasonPrimary, wantActive: "a", wantPaths: "direct",
		},
		{
			name: "no failover policy blocks",
			engine: func(t *testing.T) *Engine {
				return engineFromJSON(t, `{"matchers": [{"policy": "a"}],
					"policies": {"a": {`+none+`}}}`)
			},
			wantReason: ReasonBlockedFallback, wantActive: "a",
		},
		{
			name: "failover policy finds paths",
			engine: func(t *testing.T) *Engine {
				return engineFromJSON(t, `{"matchers": [{"policy": "a"}],
					"policies": {"b": {`+noISD2+`}, "a": {`+none+`, "failover": "b"}}}`)
			},
			wantReason: ReasonFailover, wantActive: "b", wantPaths: "direct",
		},
		{
			name: "failover policy finds nothing either",
			engine: func(t *testing.T) *Engine {
				return engineFromJSON(t, `{"matchers": [{"policy": "a"}],
					"policies": {"b": {`+none2+`}, "a": {`+none+`, "failover": "b"}}}`)
			},
			wantReason: ReasonBlockedFallback, wantActive: "b",
		},
		{
			name: "failover of the failover policy is ignored",
			engine: func(t *testing.T) *Engine {
				return engineFromJSON(t, `{"matchers": [{"policy": "a"}],
					"policies": {"c": {}, "b": {`+none2+`, "failover": "c"},
					"a": {`+none+`, "failover": "b"}}}`)
			},
			wantReason: ReasonBlockedFallback, wantActive: "b",
		},
		{
			name: "failover loop blocks",
			engine: func(t *testing.T) *Engine {
				return engineWithoutChecks(t, "a", map[string]*Policy{
					"a": {ACL: []string{"+ 5", "-"}, Failover: "b"},
					"b": {ACL: []string{"+ 6", "-"}, Failover: "a"},
				}, "a", "b")
			},
			wantReason: ReasonBlockedFallback, wantActive: "b",
		},
		{
			name: "unknown policy of a matcher blocks",
			engine: func(t *testing.T) *Engine {
				return engineWithoutChecks(t, "ghost", map[string]*Policy{})
			},
			wantReason: ReasonBlockedFallback, wantActive: "ghost",
		},
		{
			name: "unknown failover policy blocks",
			engine: func(t *testing.T) *Engine {
				return engineWithoutChecks(t, "a", map[string]*Policy{
					"a": {ACL: []string{"+ 5", "-"}, Failover: "ghost"},
				}, "a")
			},
			wantReason: ReasonBlockedFallback, wantActive: "ghost",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, d := tt.engine(t).SelectPathsWithDecision(PacketInfo{}, failoverRulePaths())
			if d.SelectionReason != tt.wantReason || d.ActivePolicyName != tt.wantActive ||
				pathNames(got) != tt.wantPaths {
				t.Fatalf("\nwant: reason=%s active=%q paths=%q\ngot:  reason=%s active=%q paths=%q",
					tt.wantReason, tt.wantActive, tt.wantPaths,
					d.SelectionReason, d.ActivePolicyName, pathNames(got))
			}
			t.Logf("reason=%s active=%q paths=%q", d.SelectionReason, d.ActivePolicyName,
				pathNames(got))
		})
	}
}
