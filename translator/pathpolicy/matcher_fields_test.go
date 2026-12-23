package pathpolicy

import (
	"strings"
	"testing"
)

// policyWithMatchers returns a policy document with the given matcher objects
// (JSON text) and the policies "p" and "q".
func policyWithMatchers(matchers ...string) string {
	return `{"matchers":[` + strings.Join(matchers, ",") +
		`],"policies":{"p":{},"q":{}}}`
}

// TestParseRejectsUnknownMatcherFields verifies that a matcher with a field
// the policy format does not know fails to load, with the matcher index and
// the field name in the error. Without this check a matcher that only names
// an app has no condition left and matches every packet.
func TestParseRejectsUnknownMatcherFields(t *testing.T) {
	tests := []struct {
		name     string
		matchers []string
		want     []string // parts the error must contain
	}{
		{
			name:     "app_name",
			matchers: []string{`{"app_name":"x","policy":"p"}`},
			want:     []string{"matcher[0]", `"app_name"`},
		},
		{
			name:     "app_names",
			matchers: []string{`{"app_names":["x","y"],"policy":"p"}`},
			want:     []string{"matcher[0]", `"app_names"`},
		},
		{
			name:     "app_uid",
			matchers: []string{`{"app_uid":10123,"policy":"p"}`},
			want:     []string{"matcher[0]", `"app_uid"`},
		},
		{
			name:     "typo in destination",
			matchers: []string{`{"destinaton":"1-ff00:0:110","policy":"p"}`},
			want:     []string{"matcher[0]", `"destinaton"`},
		},
		{
			name: "second matcher",
			matchers: []string{
				`{"destination":"1-ff00:0:110","policy":"p"}`,
				`{"app_name":"x","policy":"q"}`,
			},
			want: []string{"matcher[1]", `"app_name"`},
		},
		{
			name:     "two unknown fields",
			matchers: []string{`{"app_uid":1,"app_name":"x","policy":"p"}`},
			want:     []string{"matcher[0]", `"app_name"`, `"app_uid"`},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := policyWithMatchers(tc.matchers...)
			_, err := ParsePolicyFile([]byte(input))
			if err == nil {
				t.Fatalf("\ninput: %s\nwant:  load error naming %s\ngot:   loaded",
					input, strings.Join(tc.want, ", "))
			}
			for _, part := range tc.want {
				if !strings.Contains(err.Error(), part) {
					t.Fatalf("\ninput: %s\nwant:  load error naming %s\ngot:   %q",
						input, strings.Join(tc.want, ", "), err.Error())
				}
			}
			t.Logf("\ninput: %s\ngot:   %q", input, err.Error())
		})
	}
}

// TestParseAcceptsKnownMatcherFields verifies that matchers with only known
// fields still load, including a matcher with no condition, which matches
// every packet on purpose.
func TestParseAcceptsKnownMatcherFields(t *testing.T) {
	tests := []struct {
		name    string
		matcher string
	}{
		{"destination", `{"destination":"1-ff00:0:110","policy":"p"}`},
		{"all fields", `{"destination":"[1-ff00:0:110,10.0.0.5]:443",` +
			`"source":"1-ff00:0:111","protocol":"tcp","traffic_class":46,"policy":"p"}`},
		{"no condition", `{"policy":"p"}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := policyWithMatchers(tc.matcher)
			if _, err := ParsePolicyFile([]byte(input)); err != nil {
				t.Fatalf("\ninput: %s\nwant:  loaded\ngot:   %q", input, err.Error())
			}
			t.Logf("\ninput: %s\ngot:   loaded", input)
		})
	}
}
