package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

	input := fetchInput(srv.URL, Options{}, "plain HTTP")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{})
	expectCode(t, input, err, CodeHTTPAvailable, srv.URL)
}

func TestFetchAllowsHTTPWhenPermitted(t *testing.T) {
	srv := httptest.NewServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{AllowHTTP: true}
	input := fetchInput(srv.URL, opts, "plain HTTP")
	expectOK(t, input, FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts))
}

func TestFetchRejectsUntrustedCert(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	input := fetchInput(srv.URL, Options{}, "HTTPS with an unknown certificate")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{})
	be := expectCode(t, input, err, CodeUntrustedCertificate, srv.URL)
	if want := serverFingerprint(t, srv); be.FingerprintSHA256 != want {
		mismatch(t, input, "fingerprintSha256="+want, "fingerprintSha256="+be.FingerprintSHA256)
	}
}

func TestFetchAcceptsPinnedCert(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{TrustedCertSHA256: []string{strings.ToUpper(serverFingerprint(t, srv))}}
	input := fetchInput(srv.URL, opts, "HTTPS, its fingerprint pinned in upper case")
	expectOK(t, input, FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts))
}

func TestFetchRejectsOtherPinnedCert(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{TrustedCertSHA256: []string{strings.Repeat("00", sha256.Size)}}
	input := fetchInput(srv.URL, opts, "HTTPS, a different fingerprint pinned")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	expectCode(t, input, err, CodeUntrustedCertificate, srv.URL)
}

func TestFetchAcceptsInsecureWhenPermitted(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	opts := Options{AllowInsecureTLS: true}
	input := fetchInput(srv.URL, opts, "HTTPS with an unknown certificate")
	expectOK(t, input, FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts))
}

// redirectingTLSServer starts a TLS server that answers every request with a
// redirect to the same path on target.
func redirectingTLSServer(t *testing.T, target string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// countingHandler wraps h and counts the requests it serves in n.
func countingHandler(h http.Handler, n *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h.ServeHTTP(w, r)
	})
}

// expectRedirectTarget fails unless be names want as the redirect target.
func expectRedirectTarget(t *testing.T, input string, be *Error, want string) {
	t.Helper()
	if be.RedirectTarget != want {
		mismatch(t, input, fmt.Sprintf("redirectTarget=%q", want), describe(be))
	}
}

func TestFetchRejectsRedirectToHTTP(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(countingHandler(newBootstrapHandler(), &hits))
	defer plain.Close()
	srv := redirectingTLSServer(t, plain.URL)

	opts := Options{TrustedCertSHA256: []string{serverFingerprint(t, srv)}}
	input := fetchInput(srv.URL, opts, "HTTPS, redirects to "+plain.URL)
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	be := expectCode(t, input, err, CodeRedirectNotAllowed, srv.URL)
	expectRedirectTarget(t, input, be, plain.URL+"/topology")
	expectCount(t, input, "requests to the redirect target", hits.Load(), 0)
}

// expectNoRedirect fetches from a TLS server that redirects to target and
// checks that the redirect is refused, target gets no request and nothing is
// written.
func expectNoRedirect(t *testing.T, target *httptest.Server, hits *atomic.Int32, allowHTTP bool) {
	t.Helper()
	srv := redirectingTLSServer(t, target.URL)
	opts := Options{AllowHTTP: allowHTTP, TrustedCertSHA256: []string{serverFingerprint(t, srv)}}
	if target.TLS != nil {
		opts.TrustedCertSHA256 = append(opts.TrustedCertSHA256, serverFingerprint(t, target))
	}
	dir := t.TempDir()
	input := fetchInput(srv.URL, opts, "HTTPS, redirects to "+target.URL)
	err := FetchWithOptions(context.Background(), srv.URL, dir, opts)
	be := expectCode(t, input, err, CodeRedirectNotAllowed, srv.URL)
	expectRedirectTarget(t, input, be, target.URL+"/topology")
	expectCount(t, input, "requests to the redirect target", hits.Load(), 0)
	expectNotWritten(t, input, dir)
}

func TestFetchRejectsRedirectToHTTPWhenPermitted(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(countingHandler(newBootstrapHandler(), &hits))
	defer plain.Close()
	expectNoRedirect(t, plain, &hits, true)
}

func TestFetchRejectsRedirectToHTTPS(t *testing.T) {
	for _, allowHTTP := range []bool{false, true} {
		var hits atomic.Int32
		target := httptest.NewTLSServer(countingHandler(newBootstrapHandler(), &hits))
		expectNoRedirect(t, target, &hits, allowHTTP)
		target.Close()
	}
}

// issueFor returns a certificate of ca for the given names and IPs that is
// valid now.
func issueFor(t *testing.T, ca *testCA, dnsNames []string, ips []net.IP) tls.Certificate {
	t.Helper()
	now := time.Now()

	return ca.issue(t, dnsNames, ips, now.Add(-time.Hour), now.Add(time.Hour))
}

// requireNameMismatch fails unless err is an *Error with
// CodeUntrustedCertificate and CertReasonNameMismatch caused by an
// x509.HostnameError, and logs input and result.
func requireNameMismatch(t *testing.T, input string, err error) {
	t.Helper()
	const want = "code=untrusted_certificate certReason=name_mismatch, " +
		"cause x509.HostnameError"
	var be *Error
	var hostErr x509.HostnameError
	if !errors.As(err, &be) || be.Code != CodeUntrustedCertificate ||
		be.CertReason != CertReasonNameMismatch || !errors.As(err, &hostErr) {
		mismatch(t, input, want, describe(err))
	}
	t.Logf("\ninput: %s\ngot:   %s", input, describe(err))
}

func TestFetchChecksNameForIPAddress(t *testing.T) {
	ca := newTestCA(t)
	srv := startTLSServer(t, issueFor(t, ca, []string{"example.org"}, nil), newBootstrapHandler())

	opts := Options{rootCAs: ca.pool()}
	input := fetchInput(srv.URL, opts, "certificate only for example.org")
	requireNameMismatch(t, input, FetchWithOptions(context.Background(), srv.URL,
		t.TempDir(), opts))
}

func TestFetchAcceptsIPAddressInCertificate(t *testing.T) {
	ca := newTestCA(t)
	cert := issueFor(t, ca, nil, []net.IP{net.ParseIP("127.0.0.1")})
	srv := startTLSServer(t, cert, newBootstrapHandler())

	dir := t.TempDir()
	opts := Options{rootCAs: ca.pool()}
	input := fetchInput(srv.URL, opts, "certificate for IP 127.0.0.1")
	expectOK(t, input, FetchWithOptions(context.Background(), srv.URL, dir, opts))
	expectWritten(t, input, dir)
}

func TestFetchChecksNameForHostname(t *testing.T) {
	ca := newTestCA(t)
	srv := startTLSServer(t, issueFor(t, ca, []string{"example.org"}, nil), newBootstrapHandler())

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	addr := "https://localhost:" + u.Port()
	opts := Options{rootCAs: ca.pool()}
	input := fetchInput(addr, opts, "certificate only for example.org")
	requireNameMismatch(t, input, FetchWithOptions(context.Background(), addr, t.TempDir(),
		opts))
}

func TestFetchReportsCertificateReason(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	expired := ca.issue(t, nil, []net.IP{net.ParseIP("127.0.0.1")},
		now.Add(-48*time.Hour), now.Add(-time.Hour))
	wrongName := issueFor(t, ca, []string{"example.org"}, nil)
	unknownCA := newTestCA(t)
	cases := []struct {
		name   string
		cert   tls.Certificate
		reason string
	}{
		{"expired", expired, CertReasonExpired},
		{"unknown authority", issueFor(t, unknownCA, nil, []net.IP{net.ParseIP("127.0.0.1")}),
			CertReasonUnknownAuthority},
		{"name mismatch", wrongName, CertReasonNameMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := startTLSServer(t, c.cert, newBootstrapHandler())
			opts := Options{rootCAs: ca.pool()}
			input := fetchInput(srv.URL, opts, "certificate: "+c.name)
			err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
			be := expectCode(t, input, err, CodeUntrustedCertificate, srv.URL)
			sum := sha256.Sum256(c.cert.Leaf.Raw)
			fp := hex.EncodeToString(sum[:])
			if be.CertReason != c.reason || be.FingerprintSHA256 != fp || be.Retryable() {
				want := fmt.Sprintf("certReason=%s fingerprintSha256=%.16s… retryable=false",
					c.reason, fp)
				mismatch(t, input, want, describe(err))
			}
		})
	}
}
