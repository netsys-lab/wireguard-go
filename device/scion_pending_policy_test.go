package device

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	bootstrap "golang.zx2c4.com/wireguard/translator/bootstrap"
)

// describePolicyStatus renders the policy part of the SCION status.
func describePolicyStatus(st scionStatus) string {
	return fmt.Sprintf("policyState=%s policyLoadError=%q", st.PolicyState, st.PolicyLoadError)
}

// expectPolicyState fails unless the device reports state and a load error
// that contains loadErr ("" means: empty).
func expectPolicyState(t *testing.T, input string, dev *Device, state SCIONPolicyState,
	loadErr string) {
	t.Helper()
	st := dev.scionStatusSnapshot()
	ok := st.PolicyState == state
	if loadErr == "" {
		ok = ok && st.PolicyLoadError == ""
	} else {
		ok = ok && strings.Contains(st.PolicyLoadError, loadErr)
	}
	if !ok {
		want := fmt.Sprintf("policyState=%s policyLoadError containing %q", state, loadErr)
		if loadErr == "" {
			want = fmt.Sprintf("policyState=%s policyLoadError=\"\"", state)
		}
		t.Fatalf("\ninput: %s\nwant:  %s\ngot:   %s", input, want, describePolicyStatus(st))
	}
	t.Logf("\ninput: %s\ngot:   %s", input, describePolicyStatus(st))
}

// expectPending fails unless err reports a pending policy.
func expectPending(t *testing.T, input string, err error) {
	t.Helper()
	if !errors.Is(err, ErrPolicyPending) {
		t.Fatalf("\ninput: %s\nwant:  ErrPolicyPending\ngot:   %v", input, err)
	}
}

// TestReloadBeforeStartIsPending verifies that a valid policy reload before the
// SCION start is kept and reported as pending instead of failing.
func TestReloadBeforeStartIsPending(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	input := "reload with 2 matchers before the start"

	err := dev.ReloadPathPolicyFromJSON([]byte(policyJSON(2)))

	expectPending(t, input, err)
	expectPolicyState(t, input, dev, SCIONPolicyPending, "")
}

// TestStartAppliesPendingPolicy verifies that the start applies a pending
// policy instead of policy.json, and only once.
func TestStartAppliesPendingPolicy(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	dir := t.TempDir()
	writePolicy(t, dir, "policy.json", policyJSON(1))
	input := "reload with 2 matchers before the start, policy.json with 1 matcher"

	expectPending(t, input, dev.ReloadPathPolicyFromJSON([]byte(policyJSON(2))))
	tr := newPolicyTestTranslator()
	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: dir}, tr)

	expectPolicy(t, input, tr, "policy with 2 matchers")
	expectPolicyState(t, input, dev, SCIONPolicyActive, "")

	again := newPolicyTestTranslator()
	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: dir}, again)
	expectPolicy(t, input+", second start", again, "policy with 1 matchers")
}

// TestSecondPendingReloadWins verifies that the last reload before the start
// is the one that the start applies.
func TestSecondPendingReloadWins(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	input := "reloads with 1, then 3 matchers before the start"

	expectPending(t, input, dev.ReloadPathPolicyFromJSON([]byte(policyJSON(1))))
	expectPending(t, input, dev.ReloadPathPolicyFromJSON([]byte(policyJSON(3))))
	tr := newPolicyTestTranslator()
	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: t.TempDir()}, tr)

	expectPolicy(t, input, tr, "policy with 3 matchers")
}

// TestEmptyPendingReloadClears verifies that removing the policy before the
// start means no policy after it, not even policy.json.
func TestEmptyPendingReloadClears(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	dir := t.TempDir()
	writePolicy(t, dir, "policy.json", policyJSON(1))
	input := "reload with 2 matchers, then empty reload, before the start; policy.json with 1 matcher"

	expectPending(t, input, dev.ReloadPathPolicyFromJSON([]byte(policyJSON(2))))
	expectPending(t, input, dev.ReloadPathPolicyFromJSON(nil))
	expectPolicyState(t, input+" (before the start)", dev, SCIONPolicyPending, "")
	tr := newPolicyTestTranslator()
	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: dir}, tr)

	expectPolicy(t, input, tr, "no policy")
	expectPolicyState(t, input, dev, SCIONPolicyNone, "")
}

// TestInvalidReloadKeepsPending verifies that an invalid reload before the
// start fails, reports the error and keeps the pending policy.
func TestInvalidReloadKeepsPending(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	input := "reload with 2 matchers, then reload of \"{\", before the start"

	expectPending(t, input, dev.ReloadPathPolicyFromJSON([]byte(policyJSON(2))))
	err := dev.ReloadPathPolicyFromJSON([]byte("{"))
	if err == nil || errors.Is(err, ErrPolicyPending) {
		t.Fatalf("\ninput: %s\nwant:  parse error\ngot:   %v", input, err)
	}
	expectPolicyState(t, input, dev, SCIONPolicyPending, "parse path policy JSON")

	tr := newPolicyTestTranslator()
	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: t.TempDir()}, tr)
	expectPolicy(t, input, tr, "policy with 2 matchers")
}

// TestStartFailureKeepsPendingAndReportsError verifies that a failed start
// reports the pending policy as not applied and keeps it for a later start.
func TestStartFailureKeepsPendingAndReportsError(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	input := "reload with 2 matchers, then a start whose download fails once (1 attempt)"

	expectPending(t, input, dev.ReloadPathPolicyFromJSON([]byte(policyJSON(2))))
	fetch := func(context.Context, string, string, bootstrap.Options) error {
		return &bootstrap.Error{Code: bootstrap.CodeUnreachable, Address: "h", Detail: "refused"}
	}
	initSCION := func(ScionDeviceConfig) error { return nil }
	cfg := ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()}
	opts := SCIONInitRetryOptions{MaxAttempts: 1, RetryDelay: time.Millisecond}
	if err := dev.initSCIONWithBootstrapRetry(context.Background(), cfg, "https://h", opts,
		fetch, initSCION); err == nil {
		t.Fatalf("\ninput: %s\nwant:  start error\ngot:   no error", input)
	}

	expectPolicyState(t, input, dev, SCIONPolicyError, "pending policy not applied")

	tr := newPolicyTestTranslator()
	dev.applyInitPolicy(cfg, tr)
	expectPolicy(t, input+", later start", tr, "policy with 2 matchers")
}

// TestReloadAfterStartIsActive verifies that a reload after the start applies
// at once and that an empty reload removes the policy.
func TestReloadAfterStartIsActive(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	tr := newPolicyTestTranslator()
	dev.publishSCIONRuntime(tr, nil, nil)

	input := "reload with 2 matchers after the start"
	if err := dev.ReloadPathPolicyFromJSON([]byte(policyJSON(2))); err != nil {
		t.Fatalf("\ninput: %s\nwant:  no error\ngot:   %v", input, err)
	}
	expectPolicy(t, input, tr, "policy with 2 matchers")
	expectPolicyState(t, input, dev, SCIONPolicyActive, "")

	input = "empty reload after the start"
	if err := dev.ReloadPathPolicyFromJSON(nil); err != nil {
		t.Fatalf("\ninput: %s\nwant:  no error\ngot:   %v", input, err)
	}
	expectPolicy(t, input, tr, "no policy")
	expectPolicyState(t, input, dev, SCIONPolicyNone, "")
}

// TestInvalidStartPolicyFileReportsError verifies that a policy.json that
// does not load leaves the tunnel without a policy and reports the error.
func TestInvalidStartPolicyFileReportsError(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	dir := t.TempDir()
	writePolicy(t, dir, "policy.json", "{")
	input := `policy.json with "{" in the config dir`
	tr := newPolicyTestTranslator()

	dev.applyInitPolicy(ScionDeviceConfig{ConfigDir: dir}, tr)

	expectPolicy(t, input, tr, "no policy")
	expectPolicyState(t, input, dev, SCIONPolicyError, "policy.json")
}
