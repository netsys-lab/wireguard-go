package device

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/scionproto/scion/pkg/addr"

	"golang.zx2c4.com/wireguard/translator/header_parsing"
)

// policyJSON returns a valid policy document with n matchers, so a test can
// tell policies apart by the number of matchers.
func policyJSON(n int) string {
	matchers := make([]string, n)
	for i := range matchers {
		matchers[i] = fmt.Sprintf(`{"destination":"1-ff00:0:%d","policy":"p"}`, 110+i)
	}
	return `{"matchers":[` + strings.Join(matchers, ",") + `],"policies":{"p":{}}}`
}

// writePolicy writes content to dir/name and returns the path.
func writePolicy(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// newPolicyTestTranslator returns a translator without path pool, enough to
// hold a policy engine.
func newPolicyTestTranslator() *header_parsing.Translator {
	br := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30042}
	return header_parsing.NewTranslator(nil, addr.MustParseIA("1-64512"), br, "", nil)
}

// describePolicy renders the policy of tr for test output: "no policy" or the
// number of matchers.
func describePolicy(tr *header_parsing.Translator) string {
	e := tr.PolicyEngine()
	if e == nil {
		return "no policy"
	}
	return fmt.Sprintf("policy with %d matchers", len(e.Matchers()))
}

// expectPolicy fails unless tr holds the policy that want describes (see
// describePolicy) and logs input and result.
func expectPolicy(t *testing.T, input string, tr *header_parsing.Translator, want string) {
	t.Helper()
	if got := describePolicy(tr); got != want {
		t.Fatalf("\ninput: %s\nwant:  %s\ngot:   %s", input, want, got)
	}
	t.Logf("\ninput: %s\ngot:   %s", input, want)
}

// TestInitPolicyPaths verifies which files the start tries: the configured
// policy file, or else policy.json in the config dir.
func TestInitPolicyPaths(t *testing.T) {
	tests := []struct {
		name string
		cfg  ScionDeviceConfig
		want []string
	}{
		{"policy file set", ScionDeviceConfig{ConfigDir: "/cfg", PolicyFile: "/etc/p.json"},
			[]string{"/etc/p.json"}},
		{"no policy file", ScionDeviceConfig{ConfigDir: "/cfg"},
			[]string{filepath.Join("/cfg", "policy.json")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf("configDir=%q policyFile=%q", tc.cfg.ConfigDir, tc.cfg.PolicyFile)
			got := initPolicyPaths(tc.cfg)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("\ninput: %s\nwant:  %q\ngot:   %q", input, tc.want, got)
			}
			t.Logf("\ninput: %s\ngot:   %q", input, got)
		})
	}
}

// TestApplyInitPolicyFromConfigDir verifies that the start loads policy.json
// from the config dir when no policy file is configured.
func TestApplyInitPolicyFromConfigDir(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	dir := t.TempDir()
	writePolicy(t, dir, "policy.json", policyJSON(2))
	tr := newPolicyTestTranslator()

	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: dir}, tr)

	expectPolicy(t, "no policy file, policy.json with 2 matchers in the config dir", tr,
		"policy with 2 matchers")
}

// TestApplyInitPolicyFileWins verifies that a configured policy file is used
// and policy.json in the config dir is not.
func TestApplyInitPolicyFileWins(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	dir := t.TempDir()
	writePolicy(t, dir, "policy.json", policyJSON(2))
	file := writePolicy(t, t.TempDir(), "explicit.json", policyJSON(3))
	tr := newPolicyTestTranslator()

	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: dir, PolicyFile: file}, tr)

	expectPolicy(t, "policy file with 3 matchers, policy.json with 2 matchers", tr,
		"policy with 3 matchers")
}

// TestApplyInitPolicyMissingFile verifies that the start goes on without a
// policy when there is no policy file.
func TestApplyInitPolicyMissingFile(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	tr := newPolicyTestTranslator()

	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: t.TempDir()}, tr)

	expectPolicy(t, "empty config dir, no policy file", tr, "no policy")
}
