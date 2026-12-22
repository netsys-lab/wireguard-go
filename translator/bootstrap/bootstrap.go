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
// trailing slashes are removed and the host is lower-cased. An address without
// "://" gets the prefix "https://" (so "host:8042" and "host" work). Only the
// schemes http and https are accepted, and the address must contain a host.
// For an empty or invalid address it returns an *Error with CodeInvalidAddress
// whose Address is the input without surrounding whitespace.
func normalizeBaseURL(raw string) (*url.URL, error) {
	input := strings.TrimSpace(raw)
	invalid := func(format string, args ...any) error {
		e := newError(CodeInvalidAddress, fmt.Errorf(format, args...))
		e.Address = input
		return e
	}
	if input == "" {
		return nil, invalid("bootstrap address is empty")
	}
	withScheme := input
	if !strings.Contains(withScheme, "://") {
		withScheme = "https://" + withScheme
	}
	u, err := url.Parse(withScheme)
	if err != nil {
		return nil, invalid("invalid bootstrap address %q: %w", input, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, invalid("unsupported bootstrap scheme %q (want http/https)", u.Scheme)
	}
	if u.Host == "" {
		return nil, invalid("invalid bootstrap address %q: missing host", input)
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

// NormalizeAddress returns the cleaned form of a bootstrap address as used in
// Error.Address: whitespace and trailing slashes removed, "https://" added if
// there is no scheme, host lower-cased, a password replaced by "xxxxx". For an
// unusable address it returns an *Error with CodeInvalidAddress.
func NormalizeAddress(raw string) (string, error) {
	u, err := normalizeBaseURL(raw)
	if err != nil {
		return "", err
	}
	return u.Redacted(), nil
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
// BootstrapFetch uses the strict default Options: it downloads only over
// https with a certificate that verifies, and reports CodeHTTPAvailable if
// only http works. Use FetchWithOptions to allow http or confirmed
// certificates. Failures are *Error values as described for FetchWithOptions.
func BootstrapFetch(ctx context.Context, baseURL, configDir string) error {
	return FetchWithOptions(ctx, baseURL, configDir, Options{})
}

// fetchTimeout bounds each HTTP request of a bootstrap download.
const fetchTimeout = 8 * time.Second

// FetchWithOptions works like BootstrapFetch, with the trust rules of opts.
//
// The first request always uses https, also for an http:// address and when
// opts.AllowHTTP is set. If it fails with CodeUnreachable or CodeTLSFailed,
// the download continues over http when opts.AllowHTTP is set; otherwise a
// short http test request is sent, its response is discarded, and the result
// is CodeHTTPAvailable if the server answers with status 2xx, else the https
// failure. Other failures (certificate, redirect, server status, content,
// unknown host) end the download without trying http. The certificate must be
// valid for the host of the address, a name or an IP address. No redirect is
// followed.
//
// Every failure is an *Error whose Address is the cleaned address (see
// NormalizeAddress).
func FetchWithOptions(ctx context.Context, baseURL, configDir string, opts Options) error {
	u, err := normalizeBaseURL(baseURL)
	if err != nil {
		return err
	}
	return withAddress(fetch(ctx, u, configDir, opts), u.Redacted())
}

// probeTimeout bounds the http test request after a failed https request.
const probeTimeout = 2 * time.Second

// fetch runs the download described for FetchWithOptions for the cleaned
// address u.
func fetch(ctx context.Context, u *url.URL, configDir string, opts Options) error {
	if err := os.MkdirAll(filepath.Join(configDir, "certs"), 0o755); err != nil {
		return newError(CodeSCIONInitFailed, fmt.Errorf("create config dir: %w", err))
	}
	f := &fetcher{client: newHTTPClient(opts, u.Hostname()), allowHTTP: opts.AllowHTTP}
	defer f.client.CloseIdleConnections()

	base := withScheme(u, "https")
	topo, err := f.get(ctx, base+"/topology", "application/json", maxTopologyBytes)
	if err != nil {
		httpsErr := classify(err, true)
		if httpsErr.Code != CodeUnreachable && httpsErr.Code != CodeTLSFailed {
			return httpsErr
		}
		base = withScheme(u, "http")
		if !opts.AllowHTTP {
			if !probe(ctx, base+"/topology", opts) {
				return httpsErr
			}
			e := newError(CodeHTTPAvailable, fmt.Errorf(
				"https failed (%s), but the server answers over http", httpsErr.Detail))
			e.Err = httpsErr
			return e
		}
		topo, err = f.get(ctx, base+"/topology", "application/json", maxTopologyBytes)
		if err != nil {
			return err
		}
	}
	return f.store(ctx, base, configDir, topo)
}

// withScheme returns u as a string with the given scheme. Without a port in u
// the default port of that scheme applies.
func withScheme(u *url.URL, scheme string) string {
	c := *u
	c.Scheme = scheme
	return c.String()
}

// probe reports whether a GET of url answers with status 2xx within
// probeTimeout. It follows no redirect and discards the body.
func probe(ctx context.Context, url string, opts Options) bool {
	client := &http.Client{
		Transport: newTransport(opts),
		Timeout:   probeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode <= 299
}

// store writes the topology topo into configDir, then downloads the TRC list
// and every TRC from base and writes them. Download failures are returned as
// *Error; a failure to write the files is an *Error with CodeSCIONInitFailed.
func (f *fetcher) store(ctx context.Context, base, configDir string, topo []byte) error {
	topoPath := filepath.Join(configDir, "topology.json")
	if err := atomicWriteFile(topoPath, topo, 0o644); err != nil {
		return newError(CodeSCIONInitFailed, fmt.Errorf("write topology.json: %w", err))
	}

	trcListBytes, err := f.get(ctx, base+"/trcs", "application/json", maxTRCListBytes)
	if err != nil {
		return err
	}
	var trcs []trcListItem
	if err := json.Unmarshal(trcListBytes, &trcs); err != nil {
		return newError(CodeInvalidResponse, fmt.Errorf("parse /trcs json: %w", err))
	}

	for _, item := range trcs {
		id := item.ID
		blobURL := fmt.Sprintf("%s/trcs/isd%d-b%d-s%d/blob", base, id.ISD, id.BaseNumber, id.Serial)
		// The bootstrap server sends TRCs as text/plain; any content type is accepted.
		blobBytes, err := f.get(ctx, blobURL, "", maxTRCBytes)
		if err != nil {
			return err
		}
		// The bootstrap server names its files like "ISD1-B1-S1.trc".
		name := fmt.Sprintf("ISD%d-B%d-S%d.trc", id.ISD, id.BaseNumber, id.Serial)
		outPath := filepath.Join(configDir, "certs", name)
		if err := atomicWriteFile(outPath, blobBytes, 0o644); err != nil {
			return newError(CodeSCIONInitFailed, fmt.Errorf("write TRC %s: %w", name, err))
		}
	}

	return nil
}

// fetcher downloads bootstrap files with one HTTP client. allowHTTP says
// whether a response without TLS may be used.
type fetcher struct {
	client    *http.Client
	allowHTTP bool
}

// maxErrorBodyBytes bounds the part of an error response kept in Error.Detail.
const maxErrorBodyBytes = 512

// get downloads url and returns the body. Every failure is an *Error: a
// transport error is mapped by classify; a response without TLS while http is
// not allowed gives CodeHTTPNotAllowed; a status other than 2xx gives
// CodeServerError with the status; a Content-Type that does not contain
// wantContentType (if both are set) or a body longer than limit bytes gives
// CodeInvalidResponse; a broken-off body gives CodeUnreachable.
func (f *fetcher) get(ctx context.Context, url string, wantContentType string,
	limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, newError(CodeInvalidAddress, fmt.Errorf("build request for %s: %w", url, err))
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, classify(err, req.URL.Scheme == "https")
	}
	defer resp.Body.Close()

	if resp.TLS == nil && !f.allowHTTP {
		return nil, newError(CodeHTTPNotAllowed,
			fmt.Errorf("GET %s: response without TLS, and http is not allowed", url))
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		e := newError(CodeServerError,
			fmt.Errorf("GET %s: http %d: %s", url, resp.StatusCode, strings.TrimSpace(string(b))))
		e.HTTPStatus = resp.StatusCode
		return nil, e
	}

	if wantContentType != "" {
		ct := resp.Header.Get("Content-Type")
		if ct != "" && !strings.Contains(ct, wantContentType) {
			return nil, newError(CodeInvalidResponse, fmt.Errorf(
				"GET %s: unexpected content-type %q (want %q)", url, ct, wantContentType))
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, newError(CodeUnreachable, fmt.Errorf("read body of %s: %w", url, err))
	}
	if int64(len(body)) > limit {
		return nil, newError(CodeInvalidResponse,
			fmt.Errorf("GET %s: response exceeds %d bytes", url, limit))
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
