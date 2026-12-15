package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

// Result is what one host told us about its certificate.
type Result struct {
	Host        string    `json:"host"`
	Address     string    `json:"address,omitempty"`
	Subject     string    `json:"subject,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	DNSNames    []string  `json:"dns_names,omitempty"`
	NotBefore   time.Time `json:"not_before,omitempty"`
	NotAfter    time.Time `json:"not_after,omitempty"`
	DaysLeft    int       `json:"days_left"`
	TLSVersion  string    `json:"tls_version,omitempty"`
	Cipher      string    `json:"cipher,omitempty"`
	ChainLength int       `json:"chain_length,omitempty"`
	SelfSigned  bool      `json:"self_signed,omitempty"`
	OCSPURL     string    `json:"ocsp_url,omitempty"`
	CRLURL      string    `json:"crl_url,omitempty"`
	Revocation  string    `json:"revocation,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// Options control one check.
type Options struct {
	Port       string        // port to connect to, default 443
	Timeout    time.Duration // dial and handshake timeout, default 10s
	ServerName string        // override SNI, for hosts behind a shared address
	Insecure   bool          // collect the certificate even if it does not verify
	Revocation bool          // fetch the CRL and check it
}

// versionName turns the numeric TLS version into the name people use.
func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// Check connects to one host, completes a handshake and reports what it found.
// A failed verification still returns the certificate, because the interesting
// part of an expired or mismatched certificate is the certificate itself.
func Check(host string, opt Options) Result {
	if opt.Port == "" {
		opt.Port = "443"
	}
	if opt.Timeout == 0 {
		opt.Timeout = 10 * time.Second
	}
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimSuffix(host, "/")

	res := Result{Host: host}
	sni := host
	if i := strings.IndexByte(sni, ':'); i > 0 && !strings.Contains(sni[i+1:], "]") {
		sni = sni[:i]
	}
	if opt.ServerName != "" {
		sni = opt.ServerName
	}
	// The input may already carry a port ("example.com:8443"), in which case
	// that port wins over the default. SplitHostPort is the only reliable way
	// to tell a port from the colons inside an IPv6 literal.
	connectHost, connectPort := host, opt.Port
	if h, p, err := net.SplitHostPort(host); err == nil {
		connectHost, connectPort = h, p
	}
	addr := net.JoinHostPort(connectHost, connectPort)

	var leaf *x509.Certificate
	// Verification is done below, after the certificate has been read, so that
	// an expired or mismatched certificate is reported with its details instead
	// of disappearing behind a handshake error.
	cfg := &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				leaf = cs.PeerCertificates[0]
			}
			res.TLSVersion = versionName(cs.Version)
			res.Cipher = tls.CipherSuiteName(cs.CipherSuite)
			res.ChainLength = len(cs.PeerCertificates)
			return nil
		},
	}

	dialer := &net.Dialer{Timeout: opt.Timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	res.Address = conn.RemoteAddr().String()

	state := conn.ConnectionState()
	if leaf == nil && len(state.PeerCertificates) > 0 {
		leaf = state.PeerCertificates[0]
	}
	if leaf == nil {
		res.Error = "handshake completed without a certificate"
		return res
	}

	res.Subject = leaf.Subject.String()
	res.Issuer = leaf.Issuer.String()
	res.DNSNames = leaf.DNSNames
	res.NotBefore = leaf.NotBefore
	res.NotAfter = leaf.NotAfter
	res.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	res.SelfSigned = leaf.Subject.String() == leaf.Issuer.String()
	if len(leaf.OCSPServer) > 0 {
		res.OCSPURL = leaf.OCSPServer[0]
	}
	if len(leaf.CRLDistributionPoints) > 0 {
		res.CRLURL = leaf.CRLDistributionPoints[0]
	}

	if !opt.Insecure {
		if err := verify(leaf, state.PeerCertificates, sni); err != nil {
			res.Error = err.Error()
		}
	}

	if opt.Revocation {
		switch {
		case res.CRLURL == "":
			res.Revocation = "no CRL distribution point in the certificate"
		default:
			var issuer *x509.Certificate
			if len(state.PeerCertificates) > 1 {
				issuer = state.PeerCertificates[1]
			}
			out, err := checkCRL(res.CRLURL, leaf, issuer, opt.Timeout)
			if err != nil {
				res.Revocation = "could not check: " + err.Error()
			} else {
				res.Revocation = out
			}
		}
	}
	return res
}

// verify runs the checks a browser would run, so the report can say what is
// wrong instead of only that something is.
func verify(leaf *x509.Certificate, chain []*x509.Certificate, host string) error {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter})
	return err
}
