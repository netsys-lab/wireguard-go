package pathpolicy

import (
	"testing"
)

// TestDefaultAsMatcherTarget follows the reference test "Match SCMP and
// short-circuit to default": a first matcher sends SCMP to the implicit
// default policy, which is not listed under policies, and a second matcher
// sends everything else to its own policy.
func TestDefaultAsMatcherTarget(t *testing.T) {
	e := engineFromJSON(t, `{
		"matchers": [
			{"protocol": "scmp", "policy": "default"},
			{"policy": "no-isd2"}
		],
		"policies": {"no-isd2": {"acl": ["- 2", "+"]}}
	}`)

	for _, tt := range []struct {
		protocol   string
		wantPolicy string
		wantPaths  string
	}{
		{protocol: "scmp", wantPolicy: "default", wantPaths: "direct via-isd2"},
		{protocol: "tcp", wantPolicy: "no-isd2", wantPaths: "direct"},
	} {
		got, d := e.SelectPathsWithDecision(PacketInfo{Protocol: tt.protocol}, failoverRulePaths())
		if d.PolicyName != tt.wantPolicy || d.SelectionReason != ReasonPrimary ||
			pathNames(got) != tt.wantPaths {
			t.Fatalf("\ninput: protocol %s\nwant:  policy=%q PRIMARY paths=%q"+
				"\ngot:   policy=%q %s paths=%q",
				tt.protocol, tt.wantPolicy, tt.wantPaths, d.PolicyName, d.SelectionReason,
				pathNames(got))
		}
		t.Logf("protocol %s -> policy=%q paths=%q", tt.protocol, d.PolicyName, pathNames(got))
	}
}

// TestDefaultAsFailoverTarget verifies that a policy may name the implicit
// default policy as its failover policy, as the editor suggests for new
// policies, and that default then takes over.
func TestDefaultAsFailoverTarget(t *testing.T) {
	e := engineFromJSON(t, `{
		"matchers": [{"policy": "strict"}],
		"policies": {"strict": {"acl": ["+ 5", "-"], "failover": "default"}}
	}`)

	got, d := e.SelectPathsWithDecision(PacketInfo{}, failoverRulePaths())
	if d.SelectionReason != ReasonFailover || d.ActivePolicyName != "default" ||
		pathNames(got) != "direct via-isd2" {
		t.Fatalf("want FAILOVER to default with all paths, got %s to %q with %q",
			d.SelectionReason, d.ActivePolicyName, pathNames(got))
	}
}
