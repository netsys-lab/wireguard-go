package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newBootstrapHandler serves a minimal topology and an empty TRC list.
func newBootstrapHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/topology", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"isd_as":"1-64512"}`))
	})
	mux.HandleFunc("/trcs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	return mux
}

// serverFingerprint returns the hex SHA-256 of the TLS test server's certificate.
func serverFingerprint(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func TestFetchRejectsHTTPByDefault(t *testing.T) {
	srv := httptest.NewServer(newBootstrapHandler())
	defer srv.Close()

	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{})
	if !errors.Is(err, ErrHTTPNotAllowed) {
		t.Fatalf("err = %v, want ErrHTTPNotAllowed", err)
	}
	if !strings.Contains(err.Error(), "http_not_allowed") {
		t.Fatalf("error text %q does not contain the code", err)
	}
}

func TestFetchAllowsHTTPWhenPermitted(t *testing.T) {
	srv := httptest.NewServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{AllowHTTP: true}
	if err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts); err != nil {
		t.Fatalf("fetch over permitted http failed: %v", err)
	}
}

func TestFetchRejectsUntrustedCert(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{})
	var untrusted *UntrustedCertificateError
	if !errors.As(err, &untrusted) {
		t.Fatalf("err = %v, want *UntrustedCertificateError", err)
	}
	if untrusted.FingerprintSHA256 != serverFingerprint(t, srv) {
		t.Fatalf("fingerprint = %s, want %s", untrusted.FingerprintSHA256, serverFingerprint(t, srv))
	}
	if !strings.Contains(err.Error(), "untrusted_certificate") {
		t.Fatalf("error text %q does not contain the code", err)
	}
}

func TestFetchAcceptsPinnedCert(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{TrustedCertSHA256: []string{strings.ToUpper(serverFingerprint(t, srv))}}
	if err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts); err != nil {
		t.Fatalf("fetch with pinned certificate failed: %v", err)
	}
}

func TestFetchRejectsOtherPinnedCert(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{TrustedCertSHA256: []string{strings.Repeat("00", sha256.Size)}}
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	var untrusted *UntrustedCertificateError
	if !errors.As(err, &untrusted) {
		t.Fatalf("err = %v, want *UntrustedCertificateError", err)
	}
}

func TestFetchAcceptsInsecureWhenPermitted(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{AllowInsecureTLS: true}
	if err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts); err != nil {
		t.Fatalf("fetch with permitted insecure TLS failed: %v", err)
	}
}
