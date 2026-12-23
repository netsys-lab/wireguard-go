package pathpolicy

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"

	pathpool "golang.zx2c4.com/wireguard/translator/pathpool"
)

// aclTestPath builds a path named name whose metadata lists one interface per
// hop, each written as "ISD-AS#ID" (for example "1-666#2").
func aclTestPath(name string, hops ...string) pathpool.CachedPath {
	ifaces := make([]snet.PathInterface, len(hops))
	for i, h := range hops {
		ia, id, _ := strings.Cut(h, "#")
		n, err := strconv.ParseUint(id, 10, 64)
		if err != nil {
			panic(fmt.Sprintf("hop %q: %v", h, err))
		}
		ifaces[i] = snet.PathInterface{IA: mustIA(ia), ID: iface.ID(n)}
	}
	first := mustIA(strings.Split(hops[0], "#")[0])
	last := mustIA(strings.Split(hops[len(hops)-1], "#")[0])
	p := makeTestPathWithIAs(first, last, ifaces, 1500)
	p.Fingerprint = name
	return p
}

// pathNames returns the fingerprints of paths, joined by spaces.
func pathNames(paths []pathpool.CachedPath) string {
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = p.Fingerprint
	}
	return strings.Join(names, " ")
}

// TestFilterACL records how ACL rules decide over paths: rules are checked in
// order for each hop and the first match wins; a hop no rule matches is
// denied; a path passes only if all its hops pass; an empty ACL keeps all
// paths; a path without metadata passes because there is nothing to check.
func TestFilterACL(t *testing.T) {
	via666 := aclTestPath("via-1-666", "1-64512#1", "1-666#2", "1-666#3", "1-64513#4")
	via2666 := aclTestPath("via-2-666", "1-64512#1", "2-666#2", "2-666#3", "1-64513#4")
	direct := aclTestPath("direct", "1-64512#1", "1-64513#4")
	viaISD3 := aclTestPath("via-3-64534", "1-64512#1", "3-64534#5", "3-64534#6", "1-64513#4")
	inside := aclTestPath("inside-1-64512", "1-64512#1", "1-64512#2")
	noMeta := pathpool.CachedPath{Fingerprint: "no-metadata", Path: path.Path{}}

	tests := []struct {
		name  string
		acl   []string
		paths []pathpool.CachedPath
		want  string
	}{
		{
			name:  "first match wins",
			acl:   []string{"+ 1-0", "- 1-666", "-"},
			paths: []pathpool.CachedPath{via666, direct},
			want:  "via-1-666 direct",
		},
		{
			name:  "AS in any ISD",
			acl:   []string{"- 0-666", "+"},
			paths: []pathpool.CachedPath{via666, via2666, direct},
			want:  "direct",
		},
		{
			name:  "all interfaces of an AS",
			acl:   []string{"- 1-666#0", "+"},
			paths: []pathpool.CachedPath{via666, via2666, direct},
			want:  "via-2-666 direct",
		},
		{
			name:  "one interface of an AS",
			acl:   []string{"- 1-666#2", "+"},
			paths: []pathpool.CachedPath{via666, aclTestPath("via-1-666-if7", "1-64512#1", "1-666#7", "1-666#8", "1-64513#4")},
			want:  "via-1-666-if7",
		},
		{
			name:  "empty ACL keeps all",
			acl:   []string{},
			paths: []pathpool.CachedPath{via666, direct},
			want:  "via-1-666 direct",
		},
		{
			name:  "path without metadata passes",
			acl:   []string{"-"},
			paths: []pathpool.CachedPath{noMeta, direct},
			want:  "no-metadata",
		},
		{
			name:  "no matching rule denies",
			acl:   []string{"+ 1-64512"},
			paths: []pathpool.CachedPath{viaISD3, inside},
			want:  "inside-1-64512",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf("acl=%q paths=[%s]", tc.acl, pathNames(tc.paths))
			got := pathNames(filterACL(tc.acl, tc.paths))
			if got != tc.want {
				t.Fatalf("\ninput: %s\nwant:  [%s]\ngot:   [%s]", input, tc.want, got)
			}
			t.Logf("\ninput: %s\ngot:   [%s]", input, got)
		})
	}
}
