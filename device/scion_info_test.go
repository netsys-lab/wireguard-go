package device

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	bootstrap "golang.zx2c4.com/wireguard/translator/bootstrap"
)

// scionInfoFields are the fields that SCIONInfo always has, also before the
// start.
var scionInfoFields = []string{"localIA", "initState", "initAttempt", "initErrorCode",
	"initError", "policyState", "policyLoadError"}

// readSCIONInfo returns the JSON of dev.SCIONInfoJSON as text and as a map.
func readSCIONInfo(t *testing.T, dev *Device) (string, map[string]any) {
	t.Helper()
	raw, err := dev.SCIONInfoJSON()
	if err != nil {
		t.Fatalf("SCIONInfoJSON: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("SCIONInfoJSON returned %q: %v", raw, err)
	}
	return raw, m
}

// expectSCIONInfo fails unless the SCION info of dev has every field in
// scionInfoFields, none of them null, and the values in want. A want value
// that is a string starting with "~" only has to be contained.
func expectSCIONInfo(t *testing.T, input string, dev *Device, want map[string]any) {
	t.Helper()
	raw, got := readSCIONInfo(t, dev)
	wantText, _ := json.Marshal(want)
	fail := func() {
		t.Fatalf("\ninput: %s\nwant:  all of %v, none null, and %s\ngot:   %s",
			input, scionInfoFields, wantText, raw)
	}
	for _, k := range scionInfoFields {
		if v, ok := got[k]; !ok || v == nil {
			fail()
		}
	}
	for k, w := range want {
		if s, ok := w.(string); ok && strings.HasPrefix(s, "~") {
			g, _ := got[k].(string)
			if !strings.Contains(g, s[1:]) {
				fail()
			}
			continue
		}
		if fmt.Sprint(got[k]) != fmt.Sprint(w) {
			fail()
		}
	}
	t.Logf("\ninput: %s\ngot:   %s", input, raw)
}

// TestSCIONInfoJSONBeforeStart verifies that the SCION info has all state
// fields before the start: idle, no policy, no error, empty localIA.
func TestSCIONInfoJSONBeforeStart(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()

	expectSCIONInfo(t, "new device, no start", dev, map[string]any{
		"localIA": "", "initState": "idle", "initAttempt": 0, "initErrorCode": "",
		"initError": "", "policyState": "none", "policyLoadError": "",
	})
}

// TestSCIONInfoJSONNilDevice verifies that a nil device still gives {}.
func TestSCIONInfoJSONNilDevice(t *testing.T) {
	raw, err := (*Device)(nil).SCIONInfoJSON()
	if err != nil || raw != "{}" {
		t.Fatalf("\ninput: nil device\nwant:  {}\ngot:   %q (err %v)", raw, err)
	}
}

// TestSCIONInfoJSONPendingPolicy verifies that a policy reload before the
// start shows as pending.
func TestSCIONInfoJSONPendingPolicy(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	_ = dev.ReloadPathPolicyFromJSON([]byte(policyJSON(1)))

	expectSCIONInfo(t, "reload with 1 matcher before the start", dev, map[string]any{
		"initState": "idle", "policyState": "pending",
	})
}

// runStart runs the retry loop of the SCION start on dev with the given
// download result, start function and number of attempts.
func runStart(dev *Device, fetchErr error, initSCION func(ScionDeviceConfig) error,
	attempts int) error {
	fetch := func(context.Context, string, string, bootstrap.Options) error { return fetchErr }
	cfg := ScionDeviceConfig{Enabled: true, ConfigDir: "/nonexistent"}
	opts := SCIONInitRetryOptions{MaxAttempts: attempts, RetryDelay: time.Millisecond}
	return dev.initSCIONWithBootstrapRetry(context.Background(), cfg, "https://h", opts,
		fetch, initSCION)
}

// TestSCIONInfoJSONDownloadFails verifies that failed downloads show as a
// failed start with the attempt count, the code and the text of the error.
func TestSCIONInfoJSONDownloadFails(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	fetchErr := &bootstrap.Error{Code: bootstrap.CodeUnreachable, Address: "h", Detail: "refused"}

	_ = runStart(dev, fetchErr, func(ScionDeviceConfig) error { return nil }, 2)

	expectSCIONInfo(t, "download fails with unreachable, 2 attempts", dev, map[string]any{
		"localIA": "", "initState": "failed", "initAttempt": 2,
		"initErrorCode": "unreachable", "initError": "~refused",
	})
}

// TestSCIONInfoJSONFinalDownloadError verifies that a download error that is
// not retried shows as a failed start after one attempt.
func TestSCIONInfoJSONFinalDownloadError(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	fetchErr := &bootstrap.Error{Code: bootstrap.CodeInvalidAddress, Address: "h:x"}

	_ = runStart(dev, fetchErr, func(ScionDeviceConfig) error { return nil }, 3)

	expectSCIONInfo(t, "download fails with invalid_address, 3 attempts allowed", dev,
		map[string]any{"initState": "failed", "initAttempt": 1, "initErrorCode": "invalid_address"})
}

// TestSCIONInfoJSONStartFails verifies that a download that works followed by
// a SCION start that fails shows as scion_init_failed.
func TestSCIONInfoJSONStartFails(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	initSCION := func(ScionDeviceConfig) error { return fmt.Errorf("no daemon") }

	_ = runStart(dev, nil, initSCION, 1)

	expectSCIONInfo(t, "download ok, start fails with \"no daemon\", 1 attempt", dev,
		map[string]any{"initState": "failed", "initAttempt": 1,
			"initErrorCode": "scion_init_failed", "initError": "~no daemon"})
}

// TestSCIONInfoJSONReady verifies that a successful start shows as ready,
// with localIA and without an error.
func TestSCIONInfoJSONReady(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	initSCION := func(ScionDeviceConfig) error {
		dev.publishSCIONRuntime(newPolicyTestTranslator(), nil, nil)
		return nil
	}

	if err := runStart(dev, nil, initSCION, 1); err != nil {
		t.Fatalf("start: %v", err)
	}

	expectSCIONInfo(t, "download ok, start ok", dev, map[string]any{
		"localIA": "1-64512", "initState": "ready", "initAttempt": 1,
		"initErrorCode": "", "initError": "",
	})
}

// TestSCIONInfoJSONDirectStartFails verifies that InitSCION called directly
// reports its failure: one attempt, no bootstrap code.
func TestSCIONInfoJSONDirectStartFails(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()

	_ = dev.InitSCION(ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()})

	expectSCIONInfo(t, "InitSCION with an empty config dir", dev, map[string]any{
		"initState": "failed", "initAttempt": 1, "initErrorCode": "",
		"initError": "~topology",
	})
}

// TestSCIONInfoJSONSecondStartKeepsState verifies that a second InitSCION,
// which fails because SCION already runs, does not change the state.
func TestSCIONInfoJSONSecondStartKeepsState(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	initSCION := func(ScionDeviceConfig) error {
		dev.publishSCIONRuntime(newPolicyTestTranslator(), nil, nil)
		return nil
	}
	if err := runStart(dev, nil, initSCION, 1); err != nil {
		t.Fatalf("start: %v", err)
	}

	_ = dev.InitSCION(ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()})

	expectSCIONInfo(t, "started, then InitSCION again", dev, map[string]any{
		"initState": "ready", "initAttempt": 1, "initError": "",
	})
}
