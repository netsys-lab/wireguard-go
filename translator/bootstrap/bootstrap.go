package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Upper bounds for the bootstrap downloads; larger responses are rejected.
const (
	maxTopologyBytes = 1 << 20
	maxTRCListBytes  = 1 << 20
	maxTRCBytes      = 64 << 10
)

// normalizeBaseURL parses a bootstrap base address. Surrounding whitespace and
// trailing slashes are removed. An address without "://" gets the prefix
// "https://" (so "host:8042" and "host" work). Only the schemes http and https
// are accepted, and the address must contain a host. It returns an error for an
// empty or invalid address.
func normalizeBaseURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("bootstrap baseURL is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid bootstrap baseURL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported bootstrap scheme %q (want http/https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid bootstrap baseURL %q: missing host", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

// Matches bootstrap-server.py: /trcs returns [{"id":{"isd":..,"base_number":..,"serial_number":..}}]
type trcListItem struct {
	ID trcID `json:"id"`
}

type trcID struct {
	ISD        int `json:"isd"`
	BaseNumber int `json:"base_number"`
	Serial     int `json:"serial_number"`
}

// BootstrapFetch downloads topology.json and TRCs from a SCION bootstrap server
// and writes them into configDir in the layout expected by NewSciondRetriever:
//
//	configDir/topology.json
//	configDir/certs/ISD{isd}-B{base}-S{serial}.trc
//
// baseURL examples (an address without a scheme is treated as https):
//
//	https://bootstrap.example.org:443
//	bootstrap.example.org:8042
//	http://10.0.0.1:8042
//
// BootstrapFetch uses the strict default Options: http:// addresses and
// certificates that do not verify are rejected. Use FetchWithOptions to allow
// them.
func BootstrapFetch(ctx context.Context, baseURL, configDir string) error {
	return FetchWithOptions(ctx, baseURL, configDir, Options{})
}

// fetchTimeout bounds each HTTP request of a bootstrap download.
const fetchTimeout = 8 * time.Second

// FetchWithOptions works like BootstrapFetch, with the trust rules of opts. An
// http:// address without opts.AllowHTTP returns ErrHTTPNotAllowed before any
// request; a rejected server certificate returns an *UntrustedCertificateError
// (wrapped). Both can be detected with errors.Is / errors.As.
func FetchWithOptions(ctx context.Context, baseURL, configDir string, opts Options) error {
	u, err := normalizeBaseURL(baseURL)
	if err != nil {
		return err
	}
	if u.Scheme == "http" && !opts.AllowHTTP {
		return fmt.Errorf("bootstrap address %s: %w", u.Redacted(), ErrHTTPNotAllowed)
	}
	base := u.String()

	// Ensure dirs exist
	if err := os.MkdirAll(filepath.Join(configDir, "certs"), 0o755); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}

	client := newHTTPClient(opts)

	// 1) topology.json
	topoBytes, err := httpGet(ctx, client, base+"/topology", "application/json", maxTopologyBytes)
	if err != nil {
		return fmt.Errorf("fetch /topology.json: %w", err)
	}
	if err := atomicWriteFile(filepath.Join(configDir, "topology.json"), topoBytes, 0o644); err != nil {
		return fmt.Errorf("write topology.json: %w", err)
	}

	// 2) trcs list
	trcListBytes, err := httpGet(ctx, client, base+"/trcs", "application/json", maxTRCListBytes)
	if err != nil {
		return fmt.Errorf("fetch /trcs: %w", err)
	}
	var trcs []trcListItem
	if err := json.Unmarshal(trcListBytes, &trcs); err != nil {
		return fmt.Errorf("parse /trcs json: %w", err)
	}

	// 3) download each TRC blob
	for _, item := range trcs {
		id := item.ID
		blobURL := fmt.Sprintf("%s/trcs/isd%d-b%d-s%d/blob", base, id.ISD, id.BaseNumber, id.Serial)

		blobBytes, err := httpGet(ctx, client, blobURL, "", maxTRCBytes) // script uses text/plain; accept anything
		if err != nil {
			return fmt.Errorf("fetch TRC blob (ISD%d-B%d-S%d): %w", id.ISD, id.BaseNumber, id.Serial, err)
		}

		// The script’s files are named like "ISD1-B1-S1.trc"
		name := fmt.Sprintf("ISD%d-B%d-S%d.trc", id.ISD, id.BaseNumber, id.Serial)
		outPath := filepath.Join(configDir, "certs", name)

		if err := atomicWriteFile(outPath, blobBytes, 0o644); err != nil {
			return fmt.Errorf("write TRC %s: %w", name, err)
		}
	}

	return nil
}

// httpGet downloads a URL and returns the body. If wantContentType != "",
// we require the Content-Type to contain that substring (best-effort).
// A body longer than limit bytes is rejected with a "response exceeds" error.
func httpGet(ctx context.Context, client *http.Client, url string, wantContentType string,
	limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request for %s: %w", url, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		return nil, fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	if wantContentType != "" {
		ct := resp.Header.Get("Content-Type")
		if ct != "" && !strings.Contains(ct, wantContentType) {
			// not fatal if you want to be lenient, but I’d keep it strict for topology/trcs JSON
			return nil, fmt.Errorf("unexpected content-type %q (want contains %q)", ct, wantContentType)
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read body of %s: %w", url, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return body, nil
}

// atomicWriteFile writes data to a temp file then renames it.
// This avoids partially-written config if the process dies mid-write.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmp := filepath.Join(dir, "."+base+".tmp")

	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("write temp file %s: %w", tmp, err)
	}
	return os.Rename(tmp, path)
}
