package daemon

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Options controls which bootstrap servers are trusted. The zero value is
// strict: only https with a certificate that verifies against the system roots.
type Options struct {
	// AllowHTTP permits a plain http:// bootstrap address. The user has to
	// allow this explicitly.
	AllowHTTP bool
	// AllowInsecureTLS accepts any server certificate. The user has to allow
	// this explicitly.
	AllowInsecureTLS bool
	// TrustedCertSHA256 lists hex SHA-256 fingerprints of server certificates
	// the user confirmed (case is ignored). A server whose certificate does not
	// verify normally is accepted if its certificate matches one of them.
	TrustedCertSHA256 []string
}

// ErrHTTPNotAllowed is returned for an http:// bootstrap address unless
// Options.AllowHTTP is set. Its text is the code the frontend receives.
var ErrHTTPNotAllowed = errors.New("http_not_allowed")

// UntrustedCertificateError is returned when the bootstrap server's certificate
// neither verifies against the system roots nor matches a confirmed
// fingerprint. FingerprintSHA256 is the hex SHA-256 of the server certificate,
// so the frontend can ask the user to confirm it.
type UntrustedCertificateError struct {
	FingerprintSHA256 string
	Err               error
}

// Error returns "untrusted_certificate sha256=<fingerprint>: <cause>".
func (e *UntrustedCertificateError) Error() string {
	return fmt.Sprintf("untrusted_certificate sha256=%s: %v", e.FingerprintSHA256, e.Err)
}

// Unwrap returns the verification error.
func (e *UntrustedCertificateError) Unwrap() error {
	return e.Err
}

// certFingerprint returns the hex SHA-256 of a DER certificate.
func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// newHTTPClient returns an HTTP client whose TLS check follows opts: the server
// certificate must verify against the system roots for the requested host,
// unless its fingerprint is in opts.TrustedCertSHA256 or opts.AllowInsecureTLS
// is set. A rejected certificate yields an *UntrustedCertificateError.
func newHTTPClient(opts Options) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Verification is done in VerifyConnection, so that a certificate the
		// user confirmed can be accepted and a rejected one reports its fingerprint.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyServerCert(cs, opts)
		},
	}

	return &http.Client{Transport: transport, Timeout: fetchTimeout}
}

// verifyServerCert checks the peer certificate of cs as described for
// newHTTPClient.
func verifyServerCert(cs tls.ConnectionState, opts Options) error {
	if len(cs.PeerCertificates) == 0 {
		return &UntrustedCertificateError{Err: errors.New("no server certificate")}
	}

	leaf := cs.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}

	_, verifyErr := leaf.Verify(x509.VerifyOptions{
		DNSName:       cs.ServerName,
		Intermediates: intermediates,
	})
	if verifyErr == nil || opts.AllowInsecureTLS {
		return nil
	}

	fp := certFingerprint(leaf.Raw)
	for _, trusted := range opts.TrustedCertSHA256 {
		if strings.EqualFold(strings.TrimSpace(trusted), fp) {
			return nil
		}
	}

	return &UntrustedCertificateError{FingerprintSHA256: fp, Err: verifyErr}
}
