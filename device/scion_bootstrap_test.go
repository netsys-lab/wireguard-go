package device

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	bootstrap "golang.zx2c4.com/wireguard/translator/bootstrap"
)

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

	start := time.Now()
	err := dev.InitSCIONWithBootstrapRetry(context.Background(), cfg, srv.URL, opts)

	var untrusted *bootstrap.UntrustedCertificateError
	if !errors.As(err, &untrusted) {
		t.Fatalf("err = %v, want *UntrustedCertificateError", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("retry loop waited %v; want an immediate stop", elapsed)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("server saw %d requests; the TLS check must stop before any request", n)
	}
}

// TestBootstrapRetryStopsOnHTTPNotAllowed verifies that an http:// bootstrap
// address without permission ends the retry loop at once.
func TestBootstrapRetryStopsOnHTTPNotAllowed(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()

	cfg := ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()}
	opts := SCIONInitRetryOptions{MaxAttempts: 3, RetryDelay: 5 * time.Second}

	start := time.Now()
	err := dev.InitSCIONWithBootstrapRetry(context.Background(), cfg, "http://127.0.0.1:1", opts)
	if !errors.Is(err, bootstrap.ErrHTTPNotAllowed) {
		t.Fatalf("err = %v, want ErrHTTPNotAllowed", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("retry loop waited %v; want an immediate stop", elapsed)
	}
}

// TestBootstrapOptionsFromEnv verifies the environment variables of the
// command-line client.
func TestBootstrapOptionsFromEnv(t *testing.T) {
	t.Setenv("SCION_BOOTSTRAP_ALLOW_HTTP", "1")
	t.Setenv("SCION_BOOTSTRAP_CERT_SHA256", " aa , ,bb")

	opts := bootstrapOptionsFromEnv()
	if !opts.AllowHTTP {
		t.Fatal("AllowHTTP not set")
	}
	if len(opts.TrustedCertSHA256) != 2 || opts.TrustedCertSHA256[0] != "aa" ||
		opts.TrustedCertSHA256[1] != "bb" {
		t.Fatalf("TrustedCertSHA256 = %q", opts.TrustedCertSHA256)
	}

	t.Setenv("SCION_BOOTSTRAP_ALLOW_HTTP", "")
	t.Setenv("SCION_BOOTSTRAP_CERT_SHA256", "")
	if opts := bootstrapOptionsFromEnv(); opts.AllowHTTP || len(opts.TrustedCertSHA256) != 0 {
		t.Fatalf("empty environment gave %+v, want strict defaults", opts)
	}
}
