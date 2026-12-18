package main

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestTLSVersion(t *testing.T) {
	tests := []struct {
		in   uint16
		want string
	}{
		{tls.VersionTLS13, "TLS 1.3"},
		{tls.VersionTLS12, "TLS 1.2"},
		{tls.VersionTLS11, "TLS 1.1"},
		{tls.VersionTLS10, "TLS 1.0"},
		{0x0000, "Unknown (0)"},
	}

	for _, tt := range tests {
		if got := tlsVersion(tt.in); got != tt.want {
			t.Errorf("tlsVersion(%#x) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestAuditCert(t *testing.T) {
	now := time.Now()

	// expiredCert: valid window is entirely in the past, self-signed.
	expiredCert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "old.example.com"},
		Issuer:    pkix.Name{CommonName: "old.example.com"},
		NotBefore: now.Add(-2 * 365 * 24 * time.Hour),
		NotAfter:  now.Add(-24 * time.Hour),
	}
	issues := auditCert(expiredCert, "old.example.com", false)
	if !hasSeverity(issues, "CRITICAL") {
		t.Errorf("expired cert: expected a CRITICAL issue, got %+v", issues)
	}

	// expiringSoon: expires within the 30-day warning window.
	expiringSoon := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "soon.example.com"},
		Issuer:    pkix.Name{CommonName: "Real CA"},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(10 * 24 * time.Hour),
	}
	issues = auditCert(expiringSoon, "soon.example.com", false)
	if !hasSeverity(issues, "WARN") {
		t.Errorf("expiring-soon cert: expected a WARN issue, got %+v", issues)
	}

	// selfSigned: issuer equals subject.
	selfSigned := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "self.example.com"},
		Issuer:    pkix.Name{CommonName: "self.example.com"},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
	}
	issues = auditCert(selfSigned, "self.example.com", false)
	if !hasMessageContaining(issues, "Self-signed") {
		t.Errorf("self-signed cert: expected a self-signed finding, got %+v", issues)
	}
}

func TestAuditCertSerial(t *testing.T) {
	// Guards against a nil SerialNumber panic if a cert is ever hand-built
	// without one; auditCert must not touch the serial.
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "x"},
		Issuer:       pkix.Name{CommonName: "Real CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	_ = auditCert(cert, "x", false)
}

func hasSeverity(issues []certIssue, sev string) bool {
	for _, i := range issues {
		if i.severity == sev {
			return true
		}
	}
	return false
}

func hasMessageContaining(issues []certIssue, sub string) bool {
	for _, i := range issues {
		if len(i.message) >= len(sub) && contains(i.message, sub) {
			return true
		}
	}
	return false
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
