package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// describe renders err for test output: the fields of an *Error on one line,
// or the type and text of any other error.
func describe(err error) string {
	if err == nil {
		return "no error"
	}
	var be *Error
	if !errors.As(err, &be) {
		return fmt.Sprintf("%T %q", err, err.Error())
	}
	var b strings.Builder
	fmt.Fprintf(&b, "code=%s address=%q", be.Code, be.Address)
	if be.CertReason != "" {
		fmt.Fprintf(&b, " certReason=%s", be.CertReason)
	}
	if be.FingerprintSHA256 != "" {
		fmt.Fprintf(&b, " fingerprintSha256=%.16s…", be.FingerprintSHA256)
	}
	if be.RedirectTarget != "" {
		fmt.Fprintf(&b, " redirectTarget=%q", be.RedirectTarget)
	}
	if be.HTTPStatus != 0 {
		fmt.Fprintf(&b, " httpStatus=%d", be.HTTPStatus)
	}
	fmt.Fprintf(&b, " retryable=%v detail=%q", be.Retryable(), be.Detail)
	return b.String()
}

// mismatch fails the test and prints the input, the expected and the actual
// result on separate lines.
func mismatch(t *testing.T, input, want, got string) {
	t.Helper()
	t.Fatalf("\ninput: %s\nwant:  %s\ngot:   %s", input, want, got)
}

// expectCode fails unless err is an *Error with the given code and address
// and a non-empty Detail. It returns the *Error and logs input and result,
// which go test shows with -v.
func expectCode(t *testing.T, input string, err error, code Code, address string) *Error {
	t.Helper()
	var be *Error
	if !errors.As(err, &be) || be.Code != code || be.Address != address || be.Detail == "" {
		want := fmt.Sprintf("code=%s address=%q detail=<not empty>", code, address)
		mismatch(t, input, want, describe(err))
	}
	t.Logf("\ninput: %s\ngot:   %s", input, describe(err))
	return be
}

// expectOK fails unless err is nil and logs the input, which go test shows
// with -v.
func expectOK(t *testing.T, input string, err error) {
	t.Helper()
	if err != nil {
		mismatch(t, input, "no error", describe(err))
	}
	t.Logf("\ninput: %s\ngot:   no error", input)
}

// fetchInput describes a fetch for test output: the address, the options and
// what the test server does.
func fetchInput(addr string, opts Options, server string) string {
	s := fmt.Sprintf("address=%q allowHTTP=%v", addr, opts.AllowHTTP)
	if opts.AllowInsecureTLS {
		s += " allowInsecureTLS=true"
	}
	if n := len(opts.TrustedCertSHA256); n > 0 {
		s += fmt.Sprintf(" pinnedCerts=%d", n)
	}
	if opts.rootCAs != nil {
		s += " roots=test CA"
	}
	return s + " | server: " + server
}

// jsonKeys returns the sorted keys of the JSON object of v.
func jsonKeys(t *testing.T, v any) []string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestErrorJSONFieldNames(t *testing.T) {
	full := &Error{
		Code: CodeUntrustedCertificate, Address: "https://a", Detail: "d",
		FingerprintSHA256: "ab", CertReason: CertReasonExpired, RedirectTarget: "https://b",
		HTTPStatus: 500, Err: errors.New("cause"),
	}
	for _, c := range []struct {
		input string
		err   *Error
		want  string
	}{
		{"*Error with every field set", full,
			"address,certReason,code,detail,fingerprintSha256,httpStatus,redirectTarget"},
		{"*Error with only a code", &Error{Code: CodeUnreachable}, "address,code,detail"},
	} {
		got := strings.Join(jsonKeys(t, c.err), ",")
		if got != c.want {
			mismatch(t, c.input, "JSON keys "+c.want, "JSON keys "+got)
		}
		t.Logf("\ninput: %s\ngot:   JSON keys %s", c.input, got)
	}
}

func TestErrorRetryable(t *testing.T) {
	cases := []struct {
		err  *Error
		want bool
	}{
		{&Error{Code: CodeInvalidAddress}, false},
		{&Error{Code: CodeDNSNotFound}, false},
		{&Error{Code: CodeUnreachable}, true},
		{&Error{Code: CodeHTTPAvailable}, false},
		{&Error{Code: CodeHTTPNotAllowed}, false},
		{&Error{Code: CodeRedirectNotAllowed}, false},
		{&Error{Code: CodeUntrustedCertificate}, false},
		{&Error{Code: CodeTLSFailed}, true},
		{&Error{Code: CodeServerError, HTTPStatus: 404}, false},
		{&Error{Code: CodeServerError, HTTPStatus: 503}, true},
		{&Error{Code: CodeInvalidResponse}, false},
		{&Error{Code: CodeSCIONInitFailed}, true},
	}
	for _, c := range cases {
		input := fmt.Sprintf("code=%s httpStatus=%d", c.err.Code, c.err.HTTPStatus)
		got := c.err.Retryable()
		if got != c.want {
			t.Errorf("\ninput: %s\nwant:  retryable=%v\ngot:   retryable=%v",
				input, c.want, got)
			continue
		}
		t.Logf("\ninput: %s\ngot:   retryable=%v", input, got)
	}
}

func TestErrorTextAndUnwrap(t *testing.T) {
	cause := errors.New("cause")
	e := &Error{Code: CodeTLSFailed, Detail: "handshake failed", Err: cause}
	input := `code=tls_failed detail="handshake failed" err="cause"`
	if got := e.Error(); got != "tls_failed: handshake failed" {
		mismatch(t, input, `Error() = "tls_failed: handshake failed"`,
			fmt.Sprintf("Error() = %q", got))
	}
	if !errors.Is(e, cause) {
		mismatch(t, input, "errors.Is finds the cause", "errors.Is does not find it")
	}
	t.Logf("\ninput: %s\ngot:   Error() = %q, errors.Is finds the cause", input, e.Error())
}

func TestClassify(t *testing.T) {
	wrap := func(err error) error {
		return &url.Error{Op: "Get", URL: "https://x/topology", Err: err}
	}
	given := &Error{Code: CodeRedirectNotAllowed, Detail: "d"}
	httpHeader := [5]byte{'H', 'T', 'T', 'P', '/'}
	cases := []struct {
		name  string
		err   error
		https bool
		want  Code
	}{
		{"own error", wrap(given), true, CodeRedirectNotAllowed},
		{"dns not found", wrap(&net.OpError{Op: "dial", Err: &net.DNSError{
			Err: "no such host", Name: "x.invalid", IsNotFound: true}}), true, CodeDNSNotFound},
		{"dns timeout", wrap(&net.DNSError{Err: "timeout", IsTimeout: true}), true,
			CodeUnreachable},
		{"refused", wrap(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), true,
			CodeUnreachable},
		{"reset while reading", wrap(&net.OpError{Op: "read", Err: syscall.ECONNRESET}), true,
			CodeUnreachable},
		{"deadline", wrap(context.DeadlineExceeded), true, CodeUnreachable},
		{"scheme mismatch", wrap(http.ErrSchemeMismatch), true, CodeUnreachable},
		{"record header", wrap(tls.RecordHeaderError{RecordHeader: httpHeader}), true,
			CodeUnreachable},
		{"tls alert", wrap(tls.AlertError(70)), true, CodeTLSFailed},
		{"other over http", wrap(errors.New("malformed response")), false, CodeUnreachable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			input := fmt.Sprintf("https=%v err=%q", c.https, c.err.Error())
			got := classify(c.err, c.https)
			if got.Code != c.want || got.Detail == "" {
				want := fmt.Sprintf("code=%s detail=<not empty>", c.want)
				mismatch(t, input, want, describe(got))
			}
			t.Logf("\ninput: %s\ngot:   %s", input, describe(got))
		})
	}
	if classify(wrap(given), true) != given {
		mismatch(t, "an *Error inside a url.Error", "the same *Error back",
			"a different value")
	}
}

func TestWithAddress(t *testing.T) {
	e := &Error{Code: CodeUnreachable, Detail: "d"}
	_ = withAddress(&url.Error{Op: "Get", URL: "u", Err: e}, "https://a")
	if e.Address != "https://a" {
		mismatch(t, `*Error without address, set "https://a"`, `address="https://a"`,
			fmt.Sprintf("address=%q", e.Address))
	}
	_ = withAddress(e, "https://b")
	if e.Address != "https://a" {
		mismatch(t, `*Error with address "https://a", set "https://b"`,
			`address="https://a" (kept)`, fmt.Sprintf("address=%q", e.Address))
	}
	t.Logf("\ninput: set \"https://a\", then \"https://b\"\ngot:   address=%q", e.Address)
}
