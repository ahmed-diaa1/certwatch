package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A test server with a self-signed certificate is enough to check the parts of
// the report that do not depend on the public certificate authorities.
func TestCheckReadsTheCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	res := Check(addr, Options{Insecure: true, Timeout: 5 * time.Second})
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	if res.Subject == "" || res.Issuer == "" {
		t.Errorf("subject or issuer missing: %+v", res)
	}
	if res.NotAfter.IsZero() {
		t.Error("expiry missing")
	}
	if res.TLSVersion == "" || res.Cipher == "" {
		t.Errorf("negotiated parameters missing: %+v", res)
	}
	if !res.SelfSigned {
		t.Error("a self-signed test certificate should be reported as self-signed")
	}
	if res.ChainLength < 1 {
		t.Errorf("chain length = %d", res.ChainLength)
	}
}

func TestCheckReportsVerificationFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	res := Check(addr, Options{Timeout: 5 * time.Second})
	if res.Error == "" {
		t.Fatal("an untrusted certificate should produce an error")
	}
	// The certificate is still reported, which is the point: the details are
	// what tell you whether it is expired, self-signed or for another name.
	if res.NotAfter.IsZero() {
		t.Error("certificate details should survive a verification failure")
	}
}

func TestCheckReportsConnectionFailure(t *testing.T) {
	// Port 1 on the loopback address refuses connections.
	res := Check("127.0.0.1", Options{Port: "1", Timeout: 2 * time.Second})
	if res.Error == "" {
		t.Fatal("a refused connection should produce an error")
	}
	if res.NotAfter.IsZero() == false {
		t.Error("there is no certificate here, so none should be reported")
	}
}

func TestVersionNames(t *testing.T) {
	cases := map[uint16]string{
		tls.VersionTLS10: "TLS 1.0",
		tls.VersionTLS11: "TLS 1.1",
		tls.VersionTLS12: "TLS 1.2",
		tls.VersionTLS13: "TLS 1.3",
	}
	for v, want := range cases {
		if got := versionName(v); got != want {
			t.Errorf("versionName(%d) = %q, want %q", v, got, want)
		}
	}
}
