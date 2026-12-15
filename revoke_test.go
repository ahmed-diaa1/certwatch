package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type pki struct {
	caCert  *x509.Certificate
	caKey   *rsa.PrivateKey
	leaf    *x509.Certificate
	leafKey *rsa.PrivateKey
}

func makePKI(t *testing.T) pki {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242),
		Subject:      pkix.Name{CommonName: "leaf.example.com"},
		DNSNames:     []string{"leaf.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return pki{caCert: caCert, caKey: caKey, leaf: leaf, leafKey: leafKey}
}

func makeCRL(t *testing.T, p pki, revoked []*big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
	}
	for _, serial := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: serial, RevocationTime: time.Now().Add(-time.Hour)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, p.caCert, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func serve(t *testing.T, body []byte, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCheckCRLReportsARevokedCertificate(t *testing.T) {
	p := makePKI(t)
	srv := serve(t, makeCRL(t, p, []*big.Int{p.leaf.SerialNumber}), http.StatusOK)
	got, err := checkCRL(srv.URL, p.leaf, p.caCert, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "revoked on") {
		t.Errorf("got %q", got)
	}
}

func TestCheckCRLReportsACleanCertificate(t *testing.T) {
	p := makePKI(t)
	srv := serve(t, makeCRL(t, p, []*big.Int{big.NewInt(9999)}), http.StatusOK)
	got, err := checkCRL(srv.URL, p.leaf, p.caCert, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got != "not revoked" {
		t.Errorf("got %q", got)
	}
}

func TestCheckCRLRejectsAnUnsignedCRL(t *testing.T) {
	p := makePKI(t)
	other := makePKI(t)
	srv := serve(t, makeCRL(t, other, []*big.Int{p.leaf.SerialNumber}), http.StatusOK)
	if _, err := checkCRL(srv.URL, p.leaf, p.caCert, 5*time.Second); err == nil {
		t.Fatal("a CRL signed by another CA should be refused")
	}
}

func TestCheckCRLHandlesBadResponses(t *testing.T) {
	p := makePKI(t)
	srv := serve(t, []byte("not a crl"), http.StatusOK)
	if _, err := checkCRL(srv.URL, p.leaf, p.caCert, 5*time.Second); err == nil {
		t.Error("expected an error for a body that is not a CRL")
	}
	missing := serve(t, nil, http.StatusNotFound)
	if _, err := checkCRL(missing.URL, p.leaf, p.caCert, 5*time.Second); err == nil {
		t.Error("expected an error for a 404")
	}
}
