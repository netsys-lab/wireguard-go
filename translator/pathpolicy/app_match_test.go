package pathpolicy

import (
	"strings"
	"testing"

	"github.com/scionproto/scion/pkg/addr"
)

// TestAppMatchLoads verifies that a matcher may carry an app_match ID instead
// of app names: valid IDs load, and an empty, malformed, too long or repeated
// ID is a load error naming the matcher. App names stay a load error.
func TestAppMatchLoads(t *testing.T) {
	long := strings.Repeat("a", 65)
	tests := []struct {
		name     string
		matchers []string
		wantErr  string // exact error text; empty: loads
	}{
		{
			name: "valid IDs",
			matchers: []string{
				`{"app_match":"m2","policy":"p"}`,
				`{"app_match":"Signal_1.a-b","protocol":"udp","policy":"q"}`,
				`{"app_match":"` + strings.Repeat("z", 64) + `","policy":"p"}`,
			},
		},
		{
			name:     "empty",
			matchers: []string{`{"app_match":"","policy":"p"}`},
			wantErr: `validate policy syntax: matcher[0]: invalid app_match "": ` +
				`want 1 to 64 letters, digits, '.', '_' or '-'`,
		},
		{
			name: "space",
			matchers: []string{
				`{"destination":"1-64512","policy":"p"}`,
				`{"app_match":"m 2","policy":"p"}`,
			},
			wantErr: `validate policy syntax: matcher[1]: invalid app_match "m 2": ` +
				`want 1 to 64 letters, digits, '.', '_' or '-'`,
		},
		{
			name:     "65 characters",
			matchers: []string{`{"app_match":"` + long + `","policy":"p"}`},
			wantErr: `validate policy syntax: matcher[0]: invalid app_match "` + long + `": ` +
				`want 1 to 64 letters, digits, '.', '_' or '-'`,
		},
		{
			name: "used twice",
			matchers: []string{
				`{"protocol":"tcp","policy":"q"}`,
				`{"app_match":"m2","policy":"p"}`,
				`{"protocol":"udp","policy":"q"}`,
				`{"app_match":"m2","protocol":"tcp","policy":"q"}`,
			},
			wantErr: `validate policy syntax: matcher[3]: ` +
				`app_match "m2" is also used by matcher[1]`,
		},
		{
			name:     "app_name",
			matchers: []string{`{"app_name":"org.thoughtcrime.securesms","policy":"p"}`},
			wantErr:  `matcher[0]: unknown field "app_name"`,
		},
		{
			name:     "app_names",
			matchers: []string{`{"app_names":["a","b"],"policy":"p"}`},
			wantErr:  `matcher[0]: unknown field "app_names"`,
		},
		{
			name:     "app_uid with app_match",
			matchers: []string{`{"app_match":"m1","app_uid":10123,"policy":"p"}`},
			wantErr:  `matcher[0]: unknown field "app_uid"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := policyWithMatchers(tc.matchers...)
			_, err := ParsePolicyFile([]byte(input))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("\ninput: %s\nwant:  loaded\ngot:   %q", input, err.Error())
			case tc.wantErr != "" && err == nil:
				t.Fatalf("\ninput: %s\nwant:  %q\ngot:   loaded", input, tc.wantErr)
			case tc.wantErr != "" && err.Error() != tc.wantErr:
				t.Fatalf("\ninput: %s\nwant:  %q\ngot:   %q", input, tc.wantErr, err.Error())
			}
			t.Logf("\ninput: %s\ngot:   %v", input, err)
		})
	}
}

// appMatchPolicy has, in this order, a matcher for TCP port 22 to 2-ff00:0:220
// without an app condition, an app matcher "m2" and an app matcher "m3" for
// UDP only.
const appMatchPolicy = `{"matchers": [
	{"destination": "[2-ff00:0:220,0]:22", "policy": "direct"},
	{"app_match": "m2", "policy": "only-ch"},
	{"app_match": "m3", "protocol": "udp", "policy": "fast"}
], "policies": {"direct": {}, "only-ch": {}, "fast": {}}}`

// TestAppMatchNeedsAnswer verifies that an app matcher matches only if the
// app named its ID, that the other conditions of the matcher still apply,
// that IDs no matcher has do not count, and that the matchers are tried in
// the user's order, so a more specific matcher before an app matcher wins.
func TestAppMatchNeedsAnswer(t *testing.T) {
	pf, err := ParsePolicyFile([]byte(appMatchPolicy))
	if err != nil {
		t.Fatal(err)
	}
	dst := addr.MustParseIA("2-ff00:0:220")
	tests := []struct {
		name       string
		proto      string
		port       uint16
		answer     []string
		wantPolicy string
		wantIndex  int
	}{
		{"answer names m2", "tcp", 443, []string{"m2"}, "only-ch", 1},
		{"no answer", "tcp", 443, nil, "default", -1},
		{"unknown ID", "tcp", 443, []string{"x9"}, "default", -1},
		{"matcher before app matcher wins", "tcp", 22, []string{"m2"}, "direct", 0},
		{"m3 is for UDP only", "tcp", 443, []string{"m3"}, "default", -1},
		{"m3 with UDP", "udp", 443, []string{"m3"}, "fast", 2},
		{"first of two in the user's order", "udp", 443, []string{"m3", "m2"}, "only-ch", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info := PacketInfo{DstIA: dst, Protocol: tc.proto, DstPort: tc.port,
				AppMatches: tc.answer}
			policy, idx := MatchPacketWithIndex(pf.Matchers, info)
			if policy != tc.wantPolicy || idx != tc.wantIndex {
				t.Fatalf("\n%s to port %d, answer %q\n"+
					"want:  %s (matcher %d)\ngot:   %s (matcher %d)",
					tc.proto, tc.port, tc.answer, tc.wantPolicy, tc.wantIndex, policy, idx)
			}
			t.Logf("%s to port %d, answer %q: %s (matcher %d)",
				tc.proto, tc.port, tc.answer, policy, idx)
		})
	}
}

// TestDecisionFromApp verifies that a decision tells whether the matching
// matcher has an app condition, also when its policy fails over, and that it
// does not when a matcher without app condition or no matcher matches.
func TestDecisionFromApp(t *testing.T) {
	e := engineFromJSON(t, `{"matchers": [
		{"protocol": "tcp", "policy": "tcp-only"},
		{"app_match": "m1", "policy": "no-path"}
	], "policies": {"tcp-only": {}, "no-path": {"acl": ["-"], "failover": "default"}}}`)
	paths := failoverRulePaths()
	tests := []struct {
		name        string
		info        PacketInfo
		wantFromApp bool
		wantReason  SelectionReason
	}{
		{"matcher without app", PacketInfo{Protocol: "tcp", AppMatches: []string{"m1"}},
			false, ReasonPrimary},
		{"app matcher, failover", PacketInfo{Protocol: "udp", AppMatches: []string{"m1"}},
			true, ReasonFailover},
		{"no matcher", PacketInfo{Protocol: "udp"}, false, ReasonPrimary},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, d := e.SelectPathsWithDecision(tc.info, paths)
			if d.FromApp != tc.wantFromApp || d.SelectionReason != tc.wantReason {
				t.Fatalf("\nwant:  FromApp=%v reason=%s\ngot:   %+v",
					tc.wantFromApp, tc.wantReason, d)
			}
			t.Logf("%+v", d)
		})
	}
}
