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

	err := BootstrapFetch(context.Background(), srv.URL, t.TempDir())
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
	if err := BootstrapFetch(context.Background(), srv.URL, dir); err != nil {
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
