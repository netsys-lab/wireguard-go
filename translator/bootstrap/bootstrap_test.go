package daemon

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBootstrapFetchRejectsOversizedTopology checks that a /topology response of
// 2 MiB makes BootstrapFetch fail with a "response exceeds" error.
func TestBootstrapFetchRejectsOversizedTopology(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(make([]byte, 2<<20))
	}))
	defer srv.Close()

	opts := Options{AllowHTTP: true}
	input := fetchInput(srv.URL, opts, "topology of 2 MiB")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	be := expectCode(t, input, err, CodeInvalidResponse, srv.URL)
	if !strings.Contains(be.Detail, "response exceeds") {
		mismatch(t, input, `detail containing "response exceeds"`, describe(err))
	}
}

// TestBootstrapFetchSmallResponses checks that a small topology and an empty TRC list
// are accepted and that topology.json is written.
func TestBootstrapFetchSmallResponses(t *testing.T) {
	const topo = `{"isd_as":"1-ff00:0:110"}`
	mux := http.NewServeMux()
	mux.HandleFunc("/topology", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(topo))
	})
	mux.HandleFunc("/trcs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	opts := Options{AllowHTTP: true}
	input := fetchInput(srv.URL, opts, "small topology, empty TRC list")
	expectOK(t, input, FetchWithOptions(context.Background(), srv.URL, dir, opts))
	expectFile(t, input, filepath.Join(dir, "topology.json"), topo)
}

// expectFile fails unless the file at path holds want.
func expectFile(t *testing.T, input, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		mismatch(t, input, fmt.Sprintf("%s = %q", filepath.Base(path), want),
			fmt.Sprintf("read: %v", err))
	}
	if string(got) != want {
		mismatch(t, input, fmt.Sprintf("%s = %q", filepath.Base(path), want),
			fmt.Sprintf("%s = %q", filepath.Base(path), got))
	}
	t.Logf("\ninput: %s\ngot:   %s = %q", input, filepath.Base(path), got)
}

// TestNormalizeBaseURL checks the accepted and rejected forms of a bootstrap
// base address, in particular that a missing scheme defaults to https.
func TestNormalizeBaseURL(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{name: "ip and port", in: "10.0.0.1:8042", want: "https://10.0.0.1:8042"},
		{name: "host and port", in: "host.example:8042", want: "https://host.example:8042"},
		{name: "host only", in: "host.example", want: "https://host.example"},
		{name: "trimmed with slash", in: " https://h:1/ ", want: "https://h:1"},
		{name: "http kept", in: "http://h:1", want: "http://h:1"},
		{name: "host lower-cased", in: "HTTPS://Boot.Example.ORG:8042/",
			want: "https://boot.example.org:8042"},
		{name: "unsupported scheme", in: "ftp://h", wantErr: "unsupported bootstrap scheme"},
		{name: "empty", in: "", wantErr: "empty"},
		{name: "missing host", in: "https://", wantErr: "missing host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := fmt.Sprintf("address=%q", tt.in)
			u, err := normalizeBaseURL(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					got := describe(err)
					if err == nil {
						got = fmt.Sprintf("%q, no error", u.String())
					}
					mismatch(t, input, fmt.Sprintf("error containing %q", tt.wantErr), got)
				}
				t.Logf("\ninput: %s\ngot:   %s", input, describe(err))
				return
			}
			if err != nil {
				mismatch(t, input, fmt.Sprintf("%q", tt.want), describe(err))
			}
			if got := u.String(); got != tt.want {
				mismatch(t, input, fmt.Sprintf("%q", tt.want), fmt.Sprintf("%q", got))
			}
			t.Logf("\ninput: %s\ngot:   %q", input, u.String())
		})
	}
}

// TestBootstrapFetchWritesFiles checks that topology.json and the TRC blob are
// written with the served content.
func TestBootstrapFetchWritesFiles(t *testing.T) {
	const (
		topo = `{"isd_as":"1-ff00:0:110"}`
		trc  = "trc-blob-content"
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/topology", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(topo))
	})
	mux.HandleFunc("/trcs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":{"isd":1,"base_number":1,"serial_number":1}}]`))
	})
	mux.HandleFunc("/trcs/isd1-b1-s1/blob", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(trc))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	opts := Options{AllowHTTP: true}
	input := fetchInput(srv.URL, opts, "topology, one TRC and its blob")
	expectOK(t, input, FetchWithOptions(context.Background(), srv.URL, dir, opts))
	expectFile(t, input, filepath.Join(dir, "topology.json"), topo)
	expectFile(t, input, filepath.Join(dir, "certs", "ISD1-B1-S1.trc"), trc)
}

// TestBootstrapFetchHTTPError checks that a 500 response is reported as a server error.
func TestBootstrapFetchHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	opts := Options{AllowHTTP: true}
	input := fetchInput(srv.URL, opts, "answers 500")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	be := expectCode(t, input, err, CodeServerError, srv.URL)
	if be.HTTPStatus != 500 || !strings.Contains(be.Detail, "http 500") {
		mismatch(t, input, `httpStatus=500 detail containing "http 500"`, describe(err))
	}
}

// TestBootstrapFetchWrongContentType checks that a non-JSON topology is rejected.
func TestBootstrapFetchWrongContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	opts := Options{AllowHTTP: true}
	input := fetchInput(srv.URL, opts, "answers text/html")
	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), opts)
	be := expectCode(t, input, err, CodeInvalidResponse, srv.URL)
	if !strings.Contains(be.Detail, "unexpected content-type") {
		mismatch(t, input, `detail containing "unexpected content-type"`, describe(err))
	}
}

// TestFetchRejectsInvalidAddress checks that unusable addresses fail with
// CodeInvalidAddress, carry the trimmed input and are not retryable.
func TestFetchRejectsInvalidAddress(t *testing.T) {
	for _, in := range []string{"ftp://x", "https://", "://", "", " ftp://y "} {
		input := fmt.Sprintf("address=%q", in)
		err := BootstrapFetch(context.Background(), in, t.TempDir())
		be := expectCode(t, input, err, CodeInvalidAddress, strings.TrimSpace(in))
		if be.Retryable() {
			mismatch(t, input, "retryable=false", describe(err))
		}
	}
}

// TestNormalizeAddress checks the exported form of the cleaned address.
func TestNormalizeAddress(t *testing.T) {
	const in, want = " http://User:secret@H:1/ ", "http://User:xxxxx@h:1"
	input := fmt.Sprintf("address=%q", in)
	got, err := NormalizeAddress(in)
	if err != nil || got != want {
		mismatch(t, input, fmt.Sprintf("%q", want), fmt.Sprintf("%q, err %s", got, describe(err)))
	}
	t.Logf("\ninput: %s\ngot:   %q", input, got)

	input = `address="ftp://x"`
	got, err = NormalizeAddress("ftp://x")
	if err == nil {
		mismatch(t, input, "an error", fmt.Sprintf("%q, no error", got))
	}
	t.Logf("\ninput: %s\ngot:   %s", input, describe(err))
}
