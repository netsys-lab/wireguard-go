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
	"strings"
)

// Options controls which bootstrap servers are trusted. The zero value is
// strict: only https with a certificate that verifies against the system roots.
type Options struct {
	// AllowHTTP permits downloading over plain http when https fails with
	// CodeUnreachable or CodeTLSFailed; https is still tried first. The user
	// has to allow this explicitly.
	AllowHTTP bool
	// AllowInsecureTLS accepts any server certificate. The user has to allow
	// this explicitly.
	AllowInsecureTLS bool
	// TrustedCertSHA256 lists hex SHA-256 fingerprints of server certificates
	// the user confirmed (case is ignored). A server whose certificate does not
	// verify normally is accepted if its certificate matches one of them.
	TrustedCertSHA256 []string

	// rootCAs are the roots for the certificate check; nil means the system
	// roots. It is set only by tests.
	rootCAs *x509.CertPool
	// dialContext replaces the dialer of the HTTP clients; nil means the
	// default dialer. It is set only by tests.
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// certFingerprint returns the hex SHA-256 of a DER certificate.
func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// newHTTPClient returns an HTTP client for a bootstrap from host. The server
// certificate must verify against the system roots and be valid for host, a
// name or an IP address (the hostname of the bootstrap address, without port
// or brackets), unless its fingerprint is in opts.TrustedCertSHA256 or
// opts.AllowInsecureTLS is set. A rejected certificate yields an *Error with
// CodeUntrustedCertificate. Redirects are refused (see checkRedirect).
func newHTTPClient(opts Options, host string) *http.Client {
	transport := newTransport(opts)
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Verification is done in VerifyConnection, so that a certificate the
		// user confirmed can be accepted and a rejected one reports its fingerprint.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyServerCert(cs, opts, host)
		},
	}

	return &http.Client{
		Transport:     transport,
		Timeout:       fetchTimeout,
		CheckRedirect: checkRedirect,
	}
}

// newTransport returns a copy of the default HTTP transport that dials with
// opts.dialContext if it is set.
func newTransport(opts Options) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if opts.dialContext != nil {
		transport.DialContext = opts.dialContext
	}
	return transport
}

// checkRedirect refuses every redirect with an *Error with
// CodeRedirectNotAllowed whose RedirectTarget is the target address (password
// replaced by "xxxxx"). A bootstrap only talks to the address the user gave.
func checkRedirect(req *http.Request, _ []*http.Request) error {
	target := req.URL.Redacted()
	e := newError(CodeRedirectNotAllowed, fmt.Errorf("server redirects to %s", target))
	e.RedirectTarget = target
	return e
}

// verifyServerCert checks the peer certificate of cs as described for
// newHTTPClient: the chain and that the certificate is valid for host, a name
// or an IP address. The name comes from the caller because the TLS connection
// state has no server name when the address is an IP. A rejected certificate
// gives an *Error with CodeUntrustedCertificate, its fingerprint and the
// CertReason of the verification error.
func verifyServerCert(cs tls.ConnectionState, opts Options, host string) error {
	if len(cs.PeerCertificates) == 0 {
		e := newError(CodeUntrustedCertificate, errors.New("no server certificate"))
		e.CertReason = CertReasonOther
		return e
	}

	leaf := cs.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}

	_, verifyErr := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         opts.rootCAs,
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

	e := newError(CodeUntrustedCertificate, verifyErr)
	e.FingerprintSHA256 = fp
	e.CertReason = certReason(verifyErr)
	return e
}
