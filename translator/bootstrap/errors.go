package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"syscall"
)

// Code says why a bootstrap failed. The values are shared with the app and do
// not change.
type Code string

// Codes of a failed bootstrap.
const (
	// CodeInvalidAddress: the bootstrap address cannot be used (empty, wrong
	// scheme, no host).
	CodeInvalidAddress Code = "invalid_address"
	// CodeDNSNotFound: the host name does not exist.
	CodeDNSNotFound Code = "dns_not_found"
	// CodeUnreachable: no connection, a timeout, or a connection that broke off.
	CodeUnreachable Code = "unreachable"
	// CodeHTTPAvailable: https failed, http is not allowed, but the server
	// answers over http.
	CodeHTTPAvailable Code = "http_available"
	// CodeHTTPNotAllowed: a response arrived without TLS although http is not
	// allowed.
	CodeHTTPNotAllowed Code = "http_not_allowed"
	// CodeRedirectNotAllowed: the server answered with a redirect.
	CodeRedirectNotAllowed Code = "redirect_not_allowed"
	// CodeUntrustedCertificate: the server certificate was rejected.
	CodeUntrustedCertificate Code = "untrusted_certificate"
	// CodeTLSFailed: the TLS connection failed for a reason other than the
	// certificate.
	CodeTLSFailed Code = "tls_failed"
	// CodeServerError: the server answered with a status other than 2xx.
	CodeServerError Code = "server_error"
	// CodeInvalidResponse: the content has the wrong type, is too large, or
	// cannot be parsed.
	CodeInvalidResponse Code = "invalid_response"
	// CodeSCIONInitFailed: the files could not be stored, or SCION did not
	// start with them.
	CodeSCIONInitFailed Code = "scion_init_failed"
)

// Reasons for CodeUntrustedCertificate.
const (
	CertReasonUnknownAuthority = "unknown_authority"
	CertReasonExpired          = "expired"
	CertReasonNameMismatch     = "name_mismatch"
	CertReasonOther            = "other"
)

// Error is the error a bootstrap returns. Code says what went wrong; the other
// fields are set as documented for each of them.
type Error struct {
	// Code is the reason of the failure.
	Code Code `json:"code"`
	// Address is the cleaned bootstrap address (see NormalizeAddress); for
	// CodeInvalidAddress it is the input without surrounding whitespace.
	Address string `json:"address"`
	// Detail is a text for humans. It is not meant for detecting the reason.
	Detail string `json:"detail"`
	// FingerprintSHA256 is the lower-case hex SHA-256 of the server
	// certificate; only for CodeUntrustedCertificate.
	FingerprintSHA256 string `json:"fingerprintSha256,omitempty"`
	// CertReason is one of the CertReason values; only for
	// CodeUntrustedCertificate.
	CertReason string `json:"certReason,omitempty"`
	// RedirectTarget is the address the server redirected to; only for
	// CodeRedirectNotAllowed.
	RedirectTarget string `json:"redirectTarget,omitempty"`
	// HTTPStatus is the status code of the response; only for
	// CodeServerError.
	HTTPStatus int `json:"httpStatus,omitempty"`
	// Err is the underlying error, if any.
	Err error `json:"-"`
}

// Error returns "<code>: <detail>".
func (e *Error) Error() string {
	return string(e.Code) + ": " + e.Detail
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error {
	return e.Err
}

// Retryable reports whether a later attempt can succeed without a change by
// the user: true for CodeUnreachable, CodeTLSFailed, CodeSCIONInitFailed and
// for CodeServerError with a status of 500 or more.
func (e *Error) Retryable() bool {
	switch e.Code {
	case CodeUnreachable, CodeTLSFailed, CodeSCIONInitFailed:
		return true
	case CodeServerError:
		return e.HTTPStatus >= 500
	default:
		return false
	}
}

// newError returns an *Error with code whose Detail is the text of err.
func newError(code Code, err error) *Error {
	return &Error{Code: code, Detail: err.Error(), Err: err}
}

// certReason maps a certificate verification error to a CertReason value.
func certReason(err error) string {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	switch {
	case errors.As(err, &unknown):
		return CertReasonUnknownAuthority
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return CertReasonExpired
	case errors.As(err, &hostname):
		return CertReasonNameMismatch
	default:
		return CertReasonOther
	}
}

// classify returns err as an *Error. An *Error in the chain is returned as it
// is. Otherwise a missing host name gives CodeDNSNotFound; an http response to
// an https request, a failed connection, a timeout or a cancelled request give
// CodeUnreachable; any other error gives CodeTLSFailed if the request used
// https and CodeUnreachable if it did not.
func classify(err error, https bool) *Error {
	var be *Error
	if errors.As(err, &be) {
		return be
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return newError(CodeDNSNotFound, err)
	}
	if isSchemeMismatch(err) || isConnectionFailure(err) {
		return newError(CodeUnreachable, err)
	}
	if https {
		return newError(CodeTLSFailed, err)
	}
	return newError(CodeUnreachable, err)
}

// isSchemeMismatch reports whether err says that the server answered an https
// request with plain http.
func isSchemeMismatch(err error) bool {
	if errors.Is(err, http.ErrSchemeMismatch) {
		return true
	}
	var rec tls.RecordHeaderError
	return errors.As(err, &rec) && string(rec.RecordHeader[:]) == "HTTP/"
}

// isConnectionFailure reports whether err says that no connection could be set
// up or kept: a DNS error, a failed dial, a timeout, a cancelled request, or a
// refused, reset or unreachable connection.
func isConnectionFailure(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	for _, errno := range []syscall.Errno{
		syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EHOSTUNREACH, syscall.ENETUNREACH,
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// withAddress sets the Address of the *Error in err to addr if it is empty and
// returns err. Errors that are not an *Error are returned unchanged.
func withAddress(err error, addr string) error {
	var be *Error
	if errors.As(err, &be) && be.Address == "" {
		be.Address = addr
	}
	return err
}
