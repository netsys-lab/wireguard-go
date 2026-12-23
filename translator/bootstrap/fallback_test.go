package daemon

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// roundTripFunc lets a function serve as an http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip calls f.
func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// trustedTLSServer starts a TLS test server with h and returns it with options
// that trust its certificate.
func trustedTLSServer(t *testing.T, h http.Handler) (*httptest.Server, Options) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return srv, Options{TrustedCertSHA256: []string{serverFingerprint(t, srv)}}
}

// expectCount fails unless got equals want; what names the counted thing.
func expectCount(t *testing.T, input, what string, got, want int32) {
	t.Helper()
	if got != want {
		mismatch(t, input, fmt.Sprintf("%d %s", want, what), fmt.Sprintf("%d %s", got, what))
	}
	t.Logf("\ninput: %s\ngot:   %d %s", input, got, what)
}

func TestFetcherRejectsResponseWithoutTLS(t *testing.T) {
	plain := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{}`)),
			Request:    r,
		}, nil
	})
	f := &fetcher{client: &http.Client{Transport: plain}}
	input := "GET https://x/topology, answer without TLS, allowHTTP=false"
	_, err := f.get(context.Background(), "https://x/topology", "application/json", 1<<10)
	expectCode(t, input, err, CodeHTTPNotAllowed, "")

	f.allowHTTP = true
	input = "GET https://x/topology, answer without TLS, allowHTTP=true"
	_, err = f.get(context.Background(), "https://x/topology", "application/json", 1<<10)
	expectOK(t, input, err)
}

func TestFetchReportsServerError(t *testing.T) {
	for _, c := range []struct {
		status    int
		retryable bool
	}{{http.StatusNotFound, false}, {http.StatusServiceUnavailable, true}} {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			srv, opts := trustedTLSServer(t, http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					http.Error(w, "no", c.status)
				}))
			input := fetchInput(srv.URL, opts, fmt.Sprintf("answers %d", c.status))
			err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
			be := expectCode(t, input, err, CodeServerError, srv.URL)
			if be.HTTPStatus != c.status || be.Retryable() != c.retryable {
				want := fmt.Sprintf("httpStatus=%d retryable=%v", c.status, c.retryable)
				mismatch(t, input, want, describe(err))
			}
		})
	}
}

func TestFetchReportsInvalidResponse(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"broken trc list": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/trcs" {
				_, _ = w.Write([]byte(`{broken`))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		},
		"wrong content type": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html></html>`))
		},
		"too large": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(make([]byte, 2<<20))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv, opts := trustedTLSServer(t, h)
			input := fetchInput(srv.URL, opts, name)
			err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
			if be := expectCode(t, input, err, CodeInvalidResponse, srv.URL); be.Retryable() {
				mismatch(t, input, "retryable=false", describe(err))
			}
		})
	}
}

// countingDial returns a dialer that counts its calls in n and dials normally.
func countingDial(n *atomic.Int32) func(context.Context, string, string) (net.Conn, error) {
	var d net.Dialer
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		n.Add(1)
		return d.DialContext(ctx, network, addr)
	}
}

// refuseFirstDial returns a dialer whose first call fails like a closed port
// and whose later calls dial normally.
func refuseFirstDial() func(context.Context, string, string) (net.Conn, error) {
	var n atomic.Int32
	var d net.Dialer
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if n.Add(1) == 1 {
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		}
		return d.DialContext(ctx, network, addr)
	}
}

// swapScheme returns rawURL with its scheme replaced.
func swapScheme(t *testing.T, rawURL, scheme string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Scheme = scheme
	return u.String()
}

// expectNotWritten fails if topology.json exists in dir.
func expectNotWritten(t *testing.T, input, dir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "topology.json")); !os.IsNotExist(err) {
		mismatch(t, input, "topology.json not written",
			fmt.Sprintf("topology.json exists (stat err %v)", err))
	}
}

// expectWritten fails unless topology.json exists in dir.
func expectWritten(t *testing.T, input, dir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "topology.json")); err != nil {
		mismatch(t, input, "topology.json written", fmt.Sprintf("stat: %v", err))
	}
}

func TestFetchTriesHTTPSFirst(t *testing.T) {
	var plainRequests atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			plainRequests.Add(1)
		}
		newBootstrapHandler().ServeHTTP(w, r)
	})
	srv, opts := trustedTLSServer(t, h)
	addr := swapScheme(t, srv.URL, "http")
	for _, allowHTTP := range []bool{false, true} {
		opts.AllowHTTP = allowHTTP
		input := fetchInput(addr, opts, "HTTPS only, counts requests without TLS")
		err := FetchWithOptions(context.Background(), addr, t.TempDir(), opts)
		expectOK(t, input, err)
		expectCount(t, input, "requests without TLS", plainRequests.Load(), 0)
	}
}

func TestFetchReportsHTTPAvailableWhenHTTPSIsClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(countingHandler(newBootstrapHandler(), &hits))
	defer srv.Close()

	dir := t.TempDir()
	opts := Options{dialContext: refuseFirstDial()}
	input := fetchInput(srv.URL, opts, "plain HTTP, first connection refused (HTTPS closed)")
	err := FetchWithOptions(context.Background(), srv.URL, dir, opts)
	expectCode(t, input, err, CodeHTTPAvailable, srv.URL)
	expectCount(t, input, "requests to the HTTP server (the test request)", hits.Load(), 1)
	expectNotWritten(t, input, dir)
}

func TestFetchReportsHTTPAvailableOnSchemeMismatch(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(countingHandler(newBootstrapHandler(), &hits))
	defer srv.Close()

	for _, addr := range []string{srv.URL, swapScheme(t, srv.URL, "https")} {
		hits.Store(0)
		dir := t.TempDir()
		input := fetchInput(addr, Options{}, "plain HTTP on the port")
		err := FetchWithOptions(context.Background(), addr, dir, Options{})
		be := expectCode(t, input, err, CodeHTTPAvailable, addr)
		if be.Retryable() {
			mismatch(t, input, "retryable=false", describe(err))
		}
		expectCount(t, input, "requests to the HTTP server", hits.Load(), 1)
		expectNotWritten(t, input, dir)
	}

	dir := t.TempDir()
	opts := Options{AllowHTTP: true}
	input := fetchInput(srv.URL, opts, "plain HTTP on the port")
	expectOK(t, input, FetchWithOptions(context.Background(), srv.URL, dir, opts))
	expectWritten(t, input, dir)
}

func TestFetchNoHTTPTestAfterCertificateError(t *testing.T) {
	srv := httptest.NewTLSServer(newBootstrapHandler())
	defer srv.Close()

	var dials atomic.Int32
	opts := Options{AllowHTTP: true, dialContext: countingDial(&dials)}
	input := fetchInput(srv.URL, opts, "HTTPS with an untrusted certificate")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	expectCode(t, input, err, CodeUntrustedCertificate, srv.URL)
	expectCount(t, input, "connections (no http attempt)", dials.Load(), 1)
}

func TestFetchNoHTTPTestAfterServerError(t *testing.T) {
	srv, opts := trustedTLSServer(t, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
	var dials atomic.Int32
	opts.dialContext = countingDial(&dials)
	input := fetchInput(srv.URL, opts, "HTTPS, answers 500")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	expectCode(t, input, err, CodeServerError, srv.URL)
	expectCount(t, input, "connections (no http test)", dials.Load(), 1)
}

func TestFetchHTTPTestIgnoresRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	input := fetchInput(srv.URL, Options{}, "plain HTTP, redirects every request")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{})
	expectCode(t, input, err, CodeUnreachable, srv.URL)
}

func TestFetchReportsUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := "https://" + ln.Addr().String()
	ln.Close()

	input := fetchInput(addr, Options{}, "none, port closed")
	err = FetchWithOptions(context.Background(), addr, t.TempDir(), Options{})
	if be := expectCode(t, input, err, CodeUnreachable, addr); !be.Retryable() {
		mismatch(t, input, "retryable=true", describe(err))
	}
}

func TestFetchReportsDNSNotFound(t *testing.T) {
	var dials atomic.Int32
	notFound := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{
			Err: "no such host", Name: "bootstrap.invalid", IsNotFound: true}}
	}
	const addr = "https://bootstrap.invalid"
	opts := Options{dialContext: notFound}
	input := fetchInput(addr, opts, "none, name unknown")
	err := FetchWithOptions(context.Background(), addr, t.TempDir(), opts)
	if be := expectCode(t, input, err, CodeDNSNotFound, addr); be.Retryable() {
		mismatch(t, input, "retryable=false", describe(err))
	}
	expectCount(t, input, "dials (no http test)", dials.Load(), 1)
}

func TestFetchReportsTLSFailure(t *testing.T) {
	srv := httptest.NewUnstartedServer(newBootstrapHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}
	srv.StartTLS()
	defer srv.Close()

	input := fetchInput(srv.URL, Options{}, "speaks only TLS 1.0")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{})
	if be := expectCode(t, input, err, CodeTLSFailed, srv.URL); !be.Retryable() {
		mismatch(t, input, "retryable=true", describe(err))
	}
}
