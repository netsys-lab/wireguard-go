package device

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	bootstrap "golang.zx2c4.com/wireguard/translator/bootstrap"
)

// describeBootstrapErr renders err for test output: code, address,
// retryability and detail of a *bootstrap.Error, or the type and text of any
// other error.
func describeBootstrapErr(err error) string {
	if err == nil {
		return "no error"
	}
	var be *bootstrap.Error
	if !errors.As(err, &be) {
		return fmt.Sprintf("%T %q", err, err.Error())
	}
	return fmt.Sprintf("code=%s address=%q retryable=%v detail=%q",
		be.Code, be.Address, be.Retryable(), be.Detail)
}

// bootstrapMismatch fails the test and prints the input, the expected and the
// actual result on separate lines.
func bootstrapMismatch(t *testing.T, input, want, got string) {
	t.Helper()
	t.Fatalf("\ninput: %s\nwant:  %s\ngot:   %s", input, want, got)
}

// expectBootstrapCode fails unless err is a *bootstrap.Error with code. It
// returns the error and logs input and result, which go test shows with -v.
func expectBootstrapCode(t *testing.T, input string, err error,
	code bootstrap.Code) *bootstrap.Error {
	t.Helper()
	var be *bootstrap.Error
	if !errors.As(err, &be) || be.Code != code {
		bootstrapMismatch(t, input, "code="+string(code), describeBootstrapErr(err))
	}
	t.Logf("\ninput: %s\ngot:   %s", input, describeBootstrapErr(err))
	return be
}

// TestBootstrapRetryStopsOnUntrustedCert verifies that a bootstrap server that
// is not trusted ends the retry loop at once instead of retrying.
func TestBootstrapRetryStopsOnUntrustedCert(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dev := newCloseTestDevice()
	defer dev.Close()

	cfg := ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()}
	opts := SCIONInitRetryOptions{MaxAttempts: 3, RetryDelay: 5 * time.Second}
	input := fmt.Sprintf("address=%q (unknown certificate), 3 attempts, 5 s apart", srv.URL)

	start := time.Now()
	err := dev.InitSCIONWithBootstrapRetry(context.Background(), cfg, srv.URL, opts)
	elapsed := time.Since(start)

	expectBootstrapCode(t, input, err, bootstrap.CodeUntrustedCertificate)
	if elapsed > 2*time.Second {
		bootstrapMismatch(t, input, "stop at once (under 2 s)", fmt.Sprintf("took %v", elapsed))
	}
	if n := requests.Load(); n != 0 {
		bootstrapMismatch(t, input, "0 requests (TLS check stops before any request)",
			fmt.Sprintf("%d requests", n))
	}
	t.Logf("\ninput: %s\ngot:   took %v, %d requests", input, elapsed.Round(time.Millisecond),
		requests.Load())
}

// TestBootstrapRetryStopsOnInvalidAddress verifies that an unusable bootstrap
// address ends the retry loop at once.
func TestBootstrapRetryStopsOnInvalidAddress(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()

	cfg := ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()}
	opts := SCIONInitRetryOptions{MaxAttempts: 3, RetryDelay: 5 * time.Second}
	input := `address="ftp://x", 3 attempts, 5 s apart`

	start := time.Now()
	err := dev.InitSCIONWithBootstrapRetry(context.Background(), cfg, "ftp://x", opts)
	elapsed := time.Since(start)

	expectBootstrapCode(t, input, err, bootstrap.CodeInvalidAddress)
	if elapsed > 2*time.Second {
		bootstrapMismatch(t, input, "stop at once (under 2 s)", fmt.Sprintf("took %v", elapsed))
	}
	t.Logf("\ninput: %s\ngot:   took %v", input, elapsed.Round(time.Millisecond))
}

// TestBootstrapRetryReportsSCIONInitFailed verifies the case where the
// download works but SCION does not start: every attempt downloads and tries
// to start again, and the caller gets scion_init_failed with the cleaned
// address, so the app can tell this apart from a server problem.
func TestBootstrapRetryReportsSCIONInitFailed(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()

	var fetches, inits atomic.Int32
	fetch := func(context.Context, string, string, bootstrap.Options) error {
		fetches.Add(1)
		return nil
	}
	initSCION := func(ScionDeviceConfig) error {
		inits.Add(1)
		return errors.New("no topology")
	}
	cfg := ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()}
	opts := SCIONInitRetryOptions{MaxAttempts: 2, RetryDelay: 10 * time.Millisecond}
	input := `address="Boot.Example:8042", download works, SCION start fails, 2 attempts`

	err := dev.initSCIONWithBootstrapRetry(context.Background(), cfg, "Boot.Example:8042", opts,
		fetch, initSCION)
	be := expectBootstrapCode(t, input, err, bootstrap.CodeSCIONInitFailed)
	if be.Address != "https://boot.example:8042" {
		bootstrapMismatch(t, input, `address="https://boot.example:8042"`,
			describeBootstrapErr(err))
	}
	if fetches.Load() != 2 || inits.Load() != 2 {
		bootstrapMismatch(t, input, "2 downloads, 2 starts",
			fmt.Sprintf("%d downloads, %d starts", fetches.Load(), inits.Load()))
	}
	t.Logf("\ninput: %s\ngot:   %d downloads, %d starts", input, fetches.Load(), inits.Load())
}

// TestBootstrapRetryTimeBudget verifies that final codes take one attempt,
// retryable ones take every attempt, and that a download that hangs is cut off
// by BootstrapTimeout in each attempt, so the total time stays near
// MaxAttempts × BootstrapTimeout plus the delays.
func TestBootstrapRetryTimeBudget(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	cfg := ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()}
	noInit := func(ScionDeviceConfig) error {
		t.Error("SCION started after a failed download")
		return nil
	}

	cases := []struct {
		err   *bootstrap.Error
		calls int32
	}{
		{&bootstrap.Error{Code: bootstrap.CodeInvalidAddress}, 1},
		{&bootstrap.Error{Code: bootstrap.CodeDNSNotFound}, 1},
		{&bootstrap.Error{Code: bootstrap.CodeHTTPAvailable}, 1},
		{&bootstrap.Error{Code: bootstrap.CodeUntrustedCertificate}, 1},
		{&bootstrap.Error{Code: bootstrap.CodeRedirectNotAllowed}, 1},
		{&bootstrap.Error{Code: bootstrap.CodeServerError, HTTPStatus: 404}, 1},
		{&bootstrap.Error{Code: bootstrap.CodeUnreachable}, 3},
	}
	opts := SCIONInitRetryOptions{MaxAttempts: 3, RetryDelay: 10 * time.Millisecond,
		BootstrapTimeout: time.Second}
	for _, c := range cases {
		var calls atomic.Int32
		fetch := func(context.Context, string, string, bootstrap.Options) error {
			calls.Add(1)
			return c.err
		}
		input := fmt.Sprintf("every download fails with code=%s httpStatus=%d, 3 attempts",
			c.err.Code, c.err.HTTPStatus)
		err := dev.initSCIONWithBootstrapRetry(context.Background(), cfg, "https://b", opts,
			fetch, noInit)
		if !errors.Is(err, c.err) {
			bootstrapMismatch(t, input, "the same error back", describeBootstrapErr(err))
		}
		if n := calls.Load(); n != c.calls {
			bootstrapMismatch(t, input, fmt.Sprintf("%d attempts", c.calls),
				fmt.Sprintf("%d attempts", n))
		}
		t.Logf("\ninput: %s\ngot:   %d attempts", input, calls.Load())
	}

	var blockingCalls atomic.Int32
	blocking := func(ctx context.Context, _, _ string, _ bootstrap.Options) error {
		blockingCalls.Add(1)
		<-ctx.Done()
		return &bootstrap.Error{Code: bootstrap.CodeUnreachable, Detail: ctx.Err().Error(),
			Err: ctx.Err()}
	}
	opts = SCIONInitRetryOptions{MaxAttempts: 3, RetryDelay: 20 * time.Millisecond,
		BootstrapTimeout: 100 * time.Millisecond}
	input := "every download hangs, 3 attempts, 100 ms timeout each, 20 ms apart"
	start := time.Now()
	err := dev.initSCIONWithBootstrapRetry(context.Background(), cfg, "https://b", opts,
		blocking, noInit)
	elapsed := time.Since(start)
	expectBootstrapCode(t, input, err, bootstrap.CodeUnreachable)
	if n := blockingCalls.Load(); n != 3 {
		bootstrapMismatch(t, input, "3 attempts", fmt.Sprintf("%d attempts", n))
	}
	// The budget is 3 × 100 ms plus 2 × 20 ms. The second of slack absorbs
	// scheduling delays on a loaded machine; the bound still catches a wait
	// that ignores the per-attempt timeout.
	budget := 3*100*time.Millisecond + 2*20*time.Millisecond
	if elapsed < 300*time.Millisecond || elapsed > budget+time.Second {
		bootstrapMismatch(t, input, fmt.Sprintf("between 300ms and %v", budget+time.Second),
			fmt.Sprintf("took %v", elapsed))
	}
	t.Logf("\ninput: %s\ngot:   3 attempts in %v (budget %v)", input,
		elapsed.Round(time.Millisecond), budget)
}

// TestBootstrapOptionsFromEnv verifies the environment variables of the
// command-line client.
func TestBootstrapOptionsFromEnv(t *testing.T) {
	t.Setenv("SCION_BOOTSTRAP_ALLOW_HTTP", "1")
	t.Setenv("SCION_BOOTSTRAP_CERT_SHA256", " aa , ,bb")
	input := `SCION_BOOTSTRAP_ALLOW_HTTP="1" SCION_BOOTSTRAP_CERT_SHA256=" aa , ,bb"`

	opts := bootstrapOptionsFromEnv()
	if !opts.AllowHTTP || len(opts.TrustedCertSHA256) != 2 ||
		opts.TrustedCertSHA256[0] != "aa" || opts.TrustedCertSHA256[1] != "bb" {
		bootstrapMismatch(t, input, `AllowHTTP=true TrustedCertSHA256=["aa" "bb"]`,
			fmt.Sprintf("AllowHTTP=%v TrustedCertSHA256=%q", opts.AllowHTTP,
				opts.TrustedCertSHA256))
	}
	t.Logf("\ninput: %s\ngot:   AllowHTTP=%v TrustedCertSHA256=%q", input, opts.AllowHTTP,
		opts.TrustedCertSHA256)

	t.Setenv("SCION_BOOTSTRAP_ALLOW_HTTP", "")
	t.Setenv("SCION_BOOTSTRAP_CERT_SHA256", "")
	input = "both variables empty"
	opts = bootstrapOptionsFromEnv()
	if opts.AllowHTTP || len(opts.TrustedCertSHA256) != 0 {
		bootstrapMismatch(t, input, "AllowHTTP=false TrustedCertSHA256=[]",
			fmt.Sprintf("AllowHTTP=%v TrustedCertSHA256=%q", opts.AllowHTTP,
				opts.TrustedCertSHA256))
	}
	t.Logf("\ninput: %s\ngot:   AllowHTTP=%v TrustedCertSHA256=%q", input, opts.AllowHTTP,
		opts.TrustedCertSHA256)
}
