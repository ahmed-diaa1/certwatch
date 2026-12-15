package main

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"time"
)

// revocation fetches the certificate's CRL and says whether the certificate is
// on it.
//
// This is opt-in rather than automatic, and the reason is not laziness: the CRL
// URL comes from the certificate, so fetching it tells whoever controls that
// URL that you are looking at this certificate, from your address. That is a
// real trade and the user should make it, not the tool.
func checkCRL(url string, leaf, issuer *x509.Certificate, timeout time.Duration) (string, error) {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("could not fetch the CRL: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the CRL server answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", fmt.Errorf("could not read the CRL: %w", err)
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		return "", fmt.Errorf("the CRL could not be parsed: %w", err)
	}
	if issuer != nil {
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			return "", fmt.Errorf("the CRL is not signed by the certificate's issuer: %w", err)
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return fmt.Sprintf("revoked on %s", entry.RevocationTime.Format("2006-01-02")), nil
		}
	}
	return "not revoked", nil
}
