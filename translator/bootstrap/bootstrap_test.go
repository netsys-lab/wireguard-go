package daemon

import (
	"context"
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

	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{AllowHTTP: true})
	if err == nil {
		t.Fatal("expected an error for an oversized topology, got nil")
	}
	if !strings.Contains(err.Error(), "response exceeds") {
		t.Fatalf("unexpected error: %v", err)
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
	if err := FetchWithOptions(context.Background(), srv.URL, dir, opts); err != nil {
		t.Fatalf("BootstrapFetch: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "topology.json"))
	if err != nil {
		t.Fatalf("read topology.json: %v", err)
	}
	if string(got) != topo {
		t.Fatalf("topology.json = %q, want %q", got, topo)
	}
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
		{name: "unsupported scheme", in: "ftp://h", wantErr: "unsupported bootstrap scheme"},
		{name: "empty", in: "", wantErr: "empty"},
		{name: "missing host", in: "https://", wantErr: "missing host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := normalizeBaseURL(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("normalizeBaseURL(%q) error = %v, want containing %q", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeBaseURL(%q) unexpected error: %v", tt.in, err)
			}
			if got := u.String(); got != tt.want {
				t.Fatalf("normalizeBaseURL(%q) = %q, want %q", tt.in, got, tt.want)
			}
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
	if err := FetchWithOptions(context.Background(), srv.URL, dir, opts); err != nil {
		t.Fatalf("BootstrapFetch: %v", err)
	}
	for path, want := range map[string]string{
		filepath.Join(dir, "topology.json"):           topo,
		filepath.Join(dir, "certs", "ISD1-B1-S1.trc"): trc,
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("%s = %q, want %q", path, got, want)
		}
	}
}

// TestBootstrapFetchHTTPError checks that a 500 response is reported as an http error.
func TestBootstrapFetchHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{AllowHTTP: true})
	if err == nil || !strings.Contains(err.Error(), "http 500") {
		t.Fatalf("error = %v, want containing %q", err, "http 500")
	}
}

// TestBootstrapFetchWrongContentType checks that a non-JSON topology is rejected.
func TestBootstrapFetchWrongContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	err := FetchWithOptions(context.Background(), srv.URL, t.TempDir(), Options{AllowHTTP: true})
	if err == nil || !strings.Contains(err.Error(), "unexpected content-type") {
		t.Fatalf("error = %v, want containing %q", err, "unexpected content-type")
	}
}

// TestBootstrapFetchRejectsScheme checks that a non-http(s) base address fails.
func TestBootstrapFetchRejectsScheme(t *testing.T) {
	err := BootstrapFetch(context.Background(), "ftp://x", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "unsupported bootstrap scheme") {
		t.Fatalf("error = %v, want containing %q", err, "unsupported bootstrap scheme")
	}
}
