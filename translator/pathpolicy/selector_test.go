package pathpolicy

import (
	"testing"

	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// TestSelectorLoads verifies that a policy may name a selector: none, or
// highest_bandwidth or random; lowest_rtt, other selectors and fields a
// policy does not know are load errors. A policy that extends another
// inherits its selector unless it names its own.
func TestSelectorLoads(t *testing.T) {
	tests := []struct {
		name     string
		policies string
		wantErr  string // exact error text; empty: loads
	}{
		{name: "no selector", policies: `"p": {"acl": ["+"]}`},
		{name: "highest_bandwidth", policies: `"p": {"selector": "highest_bandwidth"}`},
		{name: "random", policies: `"p": {"selector": "random"}`},
		{
			name:     "lowest_rtt",
			policies: `"p": {"selector": "lowest_rtt"}`,
			wantErr: `validate policy syntax: policy "p": ` +
				`selector "lowest_rtt" is not supported yet`,
		},
		{
			name:     "unknown selector",
			policies: `"p": {"selector": "fastest"}`,
			wantErr: `validate policy syntax: policy "p": unknown selector "fastest": ` +
				`want highest_bandwidth or random`,
		},
		{
			name:     "unknown field",
			policies: `"p": {"selektor": "random"}`,
			wantErr:  `policy "p": unknown field "selektor"`,
		},
		{
			name:     "two unknown fields",
			policies: `"p": {"b": 1, "a": 2}`,
			wantErr:  `policy "p": unknown fields "a", "b"`,
		},
		{
			name:     "unknown field in the second policy",
			policies: `"p": {}, "q": {"extends": "p", "orderin": ["hops_asc"]}`,
			wantErr:  `policy "q": unknown field "orderin"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := `{"matchers": [{"policy": "p"}], "policies": {` + tc.policies + `}}`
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

// TestSelectorExtends verifies that a policy inherits the selector of the
// policy it extends and that its own selector wins.
func TestSelectorExtends(t *testing.T) {
	resolved, err := loadPolicyJSON(`{"policies": {
		"base": {"selector": "random"},
		"child": {"extends": "base"},
		"own": {"extends": "base", "selector": "highest_bandwidth"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"base": "random", "child": "random", "own": "highest_bandwidth", "default": "",
	} {
		if got := resolved[name].Selector; got != want {
			t.Fatalf("policy %q: want selector %q, got %q", name, want, got)
		}
	}
}

// bwPath returns a path named name whose two links declare the bandwidths bw
// in kbit/s (0: not declared).
func bwPath(name string, bw ...uint64) pathpool.CachedPath {
	p := makeTestPath(mustIA("1-64512"), mustIA("1-64513"), []uint64{1, 2, 3}, 1400, nil, bw)
	p.Fingerprint = name
	return p
}

// TestChoosePath verifies how each selector chooses the path of a flow among
// the allowed paths, and that the path of the flow stays while it is allowed.
func TestChoosePath(t *testing.T) {
	a, b, c := bwPath("a", 100, 500), bwPath("b", 2000, 800), bwPath("c", 900)
	none1, none2 := bwPath("n1"), bwPath("n2")
	tests := []struct {
		name     string
		selector string
		allowed  []pathpool.CachedPath
		flowFP   string
		want     string
	}{
		{"first", SelectorFirst, []pathpool.CachedPath{a, b, c}, "", "a"},
		{"path of the flow stays", SelectorFirst, []pathpool.CachedPath{a, b, c}, "c", "c"},
		{"path of the flow no longer allowed", SelectorFirst, []pathpool.CachedPath{a, b}, "c",
			"a"},
		{"highest bandwidth: smallest link counts", SelectorHighestBandwidth,
			[]pathpool.CachedPath{a, b, c}, "", "c"},
		{"highest bandwidth keeps the path of the flow", SelectorHighestBandwidth,
			[]pathpool.CachedPath{a, b, c}, "a", "a"},
		{"highest bandwidth, equal: first", SelectorHighestBandwidth,
			[]pathpool.CachedPath{b, bwPath("b2", 800)}, "", "b"},
		{"highest bandwidth, none declared: first", SelectorHighestBandwidth,
			[]pathpool.CachedPath{none1, none2}, "", "n1"},
		{"random keeps the path of the flow", SelectorRandom,
			[]pathpool.CachedPath{a, b, c}, "b", "b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ChoosePath(tc.selector, tc.allowed, tc.flowFP)
			if got.Fingerprint != tc.want {
				t.Fatalf("selector %q, allowed %s, path of the flow %q: want %s, got %s",
					tc.selector, pathNames(tc.allowed), tc.flowFP, tc.want, got.Fingerprint)
			}
		})
	}

	t.Run("random reaches every path", func(t *testing.T) {
		seen := map[string]int{}
		for range 300 {
			seen[ChoosePath(SelectorRandom, []pathpool.CachedPath{a, b, c}, "").Fingerprint]++
		}
		if len(seen) != 3 {
			t.Fatalf("300 draws: want all three paths, got %v", seen)
		}
		t.Logf("300 draws: %v", seen)
	})
}
