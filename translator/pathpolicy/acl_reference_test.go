package pathpolicy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/scionproto/scion/pkg/snet/path"

	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// examplePath is the path from 1-64512 to 3-64534 over 3-64531 and 3-64533
// in the ring topology of the test environment.
func examplePath() pathpool.CachedPath {
	return aclTestPath("example",
		"1-64512#12", "3-64531#62", "3-64531#63",
		"3-64533#211", "3-64533#212", "3-64534#222")
}

// viaISD2Path is a path from 1-64512 to 1-64513 that crosses ISD 2 and no
// AS of ISD 3.
func viaISD2Path() pathpool.CachedPath {
	return aclTestPath("via-isd2", "1-64512#11", "2-64520#1", "2-64520#2", "1-64513#5")
}

// loadPolicyJSON parses and resolves a policy file the way the engine does.
func loadPolicyJSON(data string) (map[string]*ResolvedPolicy, error) {
	pf, err := ParsePolicyFile([]byte(data))
	if err != nil {
		return nil, err
	}
	return pf.ResolvePolicies()
}

// aclPolicyJSON returns a policy file with a single policy "p" that has acl.
func aclPolicyJSON(acl []string) string {
	b, err := json.Marshal(acl)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf(`{"policies": {"p": {"acl": %s}}}`, b)
}

// TestACLLikeReference checks ACLs that load against the example path and a
// few variants, the way scionproto evaluates them: the first matching rule
// decides for each interface, and an interface pair "IN,OUT" checks the
// first number only where the path enters the AS and the second only where it
// leaves it.
func TestACLLikeReference(t *testing.T) {
	example := examplePath()
	viaISD2 := viaISD2Path()
	// to3_64531 crosses no AS of ISD 3 other than 3-64531.
	to3_64531 := aclTestPath("to-3-64531", "1-64512#12", "3-64531#62")
	// rolesSwapped enters 1-64513 at #22 and leaves it at #21.
	rolesSwapped := aclTestPath("in22-out21",
		"1-64512#13", "1-64513#22", "1-64513#21", "3-64530#31")
	// rolesMatch enters 1-64513 at #21 and leaves it at #22.
	rolesMatch := aclTestPath("in21-out22",
		"1-64512#13", "1-64513#21", "1-64513#22", "3-64530#31")
	noMeta := pathpool.CachedPath{Fingerprint: "no-metadata", Path: path.Path{}}

	tests := []struct {
		name  string
		acl   []string
		paths []pathpool.CachedPath
		want  string
	}{
		{"A1 allow all", []string{"+"}, []pathpool.CachedPath{example}, "example"},
		{"A2 deny all", []string{"-"}, []pathpool.CachedPath{example}, ""},
		{"A3 deny an ISD not on the path", []string{"- 2", "+"},
			[]pathpool.CachedPath{example}, "example"},
		{"A4 deny an ISD on the path", []string{"- 3", "+"},
			[]pathpool.CachedPath{example}, ""},
		{"A5 deny an AS", []string{"- 3-64531", "+"},
			[]pathpool.CachedPath{example}, ""},
		{"A6 deny an interface on the path", []string{"- 3-64531#62", "+"},
			[]pathpool.CachedPath{example}, ""},
		{"A6 deny an interface not on the path", []string{"- 3-64531#99", "+"},
			[]pathpool.CachedPath{example}, "example"},
		{"A7 allow list with a final deny", []string{"+ 1", "+ 3", "-"},
			[]pathpool.CachedPath{example, viaISD2}, "example"},
		{"A8 first match wins", []string{"+ 3-64531", "- 3", "+"},
			[]pathpool.CachedPath{to3_64531}, "to-3-64531"},
		{"A8 first match wins, swapped", []string{"- 3", "+ 3-64531", "+"},
			[]pathpool.CachedPath{to3_64531}, ""},
		{"A9 AS in any ISD", []string{"- 0-64531", "+"},
			[]pathpool.CachedPath{example}, ""},
		{"A10 interface pair checks roles", []string{"- 1-64513#21,22", "+"},
			[]pathpool.CachedPath{rolesSwapped, rolesMatch}, "in22-out21"},
		{"A13 path without metadata", []string{"-"},
			[]pathpool.CachedPath{noMeta, example}, "no-metadata"},
		{"A14 empty entries are skipped", []string{"", "+"},
			[]pathpool.CachedPath{example}, "example"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf("acl=%q paths=[%s]", tc.acl, pathNames(tc.paths))
			resolved, err := loadPolicyJSON(aclPolicyJSON(tc.acl))
			if err != nil {
				t.Fatalf("\ninput: %s\nload error: %v", input, err)
			}
			got := pathNames(FilterPaths(resolved["p"], tc.paths))
			if got != tc.want {
				t.Fatalf("\ninput: %s\nwant:  [%s]\ngot:   [%s]", input, tc.want, got)
			}
			t.Logf("\ninput: %s\ngot:   [%s]", input, got)
		})
	}
}

// TestACLLoadErrors checks that ACLs the reference rejects do not load, and
// that the error names the policy and the place of the problem.
func TestACLLoadErrors(t *testing.T) {
	tests := []struct {
		name string
		acl  []string
		want []string
	}{
		{"A11 no default rule", []string{"- 2"},
			[]string{`policy "p"`, "no default rule"}},
		{"A12 rule after the default rule", []string{"+", "- 2"},
			[]string{`policy "p"`, `acl rule[1] "- 2"`, "after the default rule"}},
		{"A15 rule without sign", []string{"x 1"},
			[]string{`policy "p"`, "invalid acl rule[0]"}},
		{"A15 bad interface", []string{"+ 1-64512#a"},
			[]string{`policy "p"`, "invalid acl rule[0]"}},
		{"A15 ISD out of range", []string{"+ 70000"},
			[]string{`policy "p"`, "invalid acl rule[0]"}},
		{"A15 bad AS", []string{"+ 1-x"},
			[]string{`policy "p"`, "invalid acl rule[0]"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadPolicyJSON(aclPolicyJSON(tc.acl))
			if err == nil {
				t.Fatalf("acl=%q: loaded, want an error containing %q", tc.acl, tc.want)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Fatalf("acl=%q: error %q does not contain %q", tc.acl, err, w)
				}
			}
			t.Logf("acl=%q: %v", tc.acl, err)
		})
	}
}

// TestACLExtendsReplaces checks that a policy that extends another and sets
// its own ACL replaces the ACL of the base instead of adding to it (A16).
func TestACLExtendsReplaces(t *testing.T) {
	data := `{"policies": {
		"base": {"acl": ["- 2", "+"]},
		"child": {"extends": "base", "acl": ["- 3", "+"]}
	}}`
	resolved, err := loadPolicyJSON(data)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	paths := []pathpool.CachedPath{examplePath(), viaISD2Path()}
	if got := pathNames(FilterPaths(resolved["base"], paths)); got != "example" {
		t.Fatalf("base: want [example], got [%s]", got)
	}
	if got := pathNames(FilterPaths(resolved["child"], paths)); got != "via-isd2" {
		t.Fatalf("child: want [via-isd2], got [%s]", got)
	}
}

// TestOrderingKeysOnLoad checks that all known ordering keys load (O2) and
// that an unknown key is a load error naming the policy, index and key (O1).
func TestOrderingKeysOnLoad(t *testing.T) {
	all := `{"policies": {"p": {"ordering": ["random", "hops_asc", "hops_desc",
		"meta_latency_asc", "meta_latency_desc",
		"meta_bandwidth_asc", "meta_bandwidth_desc"]}}}`
	if _, err := loadPolicyJSON(all); err != nil {
		t.Fatalf("all known keys: %v", err)
	}

	_, err := loadPolicyJSON(`{"policies": {"p": {"ordering": ["hops_asc", "latency"]}}}`)
	if err == nil {
		t.Fatal(`ordering ["hops_asc", "latency"] loaded, want an error`)
	}
	for _, w := range []string{`policy "p"`, `ordering[1] "latency"`} {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("error %q does not contain %q", err, w)
		}
	}
	t.Logf("unknown key: %v", err)
}

// TestSequenceCountsInterfaces records how a sequence is matched against the
// example path: each predicate stands for one interface, so the ASes in the
// middle need "+" (they appear with their ingress and egress interface).
func TestSequenceCountsInterfaces(t *testing.T) {
	tests := []struct {
		sequence string
		want     string
	}{
		{"1-64512 3-64531+ 3-64533+ 3-64534", "example"},
		{"1-64512 3-64531 3-64533 3-64534", ""},
		{"0*", "example"},
	}
	for _, tc := range tests {
		got := pathNames(filterSequence(tc.sequence, []pathpool.CachedPath{examplePath()}))
		if got != tc.want {
			t.Fatalf("sequence %q: want [%s], got [%s]", tc.sequence, tc.want, got)
		}
		t.Logf("sequence %q: [%s]", tc.sequence, got)
	}
}
