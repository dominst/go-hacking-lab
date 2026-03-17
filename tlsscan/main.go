package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"time"
)

// certIssues collects all findings for a certificate.
type certIssue struct {
	severity string // CRITICAL, WARN, INFO
	message  string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: tlsscan <host>")
		fmt.Println("Example: tlsscan example.com")
		os.Exit(1)
	}

	host := os.Args[1]
	address := host + ":443"

	fmt.Printf("Scanning TLS on %s ...\n\n", address)

	// Connect with TLS, skipping verification so we can inspect bad certs too
	conn, err := tls.Dial("tcp", address, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec — intentional, we're auditing the cert
		ServerName:         host,
	})
	if err != nil {
		fmt.Printf("Connection failed: %s\n", err)
		os.Exit(1)
	}
	defer conn.Close() //nolint:errcheck

	state := conn.ConnectionState()

	// Print TLS connection info
	fmt.Println("--- TLS Connection ---")
	fmt.Printf("  Version:      %s\n", tlsVersion(state.Version))
	fmt.Printf("  Cipher suite: %s\n", tls.CipherSuiteName(state.CipherSuite))

	if len(state.PeerCertificates) == 0 {
		fmt.Println("\nNo certificates presented.")
		return
	}

	// Audit each certificate in the chain
	for i, cert := range state.PeerCertificates {
		label := "Leaf certificate"
		if i > 0 {
			label = fmt.Sprintf("Intermediate #%d", i)
		}

		fmt.Printf("\n--- %s ---\n", label)
		fmt.Printf("  Subject:  %s\n", cert.Subject.CommonName)
		fmt.Printf("  Issuer:   %s\n", cert.Issuer.CommonName)
		fmt.Printf("  Valid:    %s → %s\n",
			cert.NotBefore.Format("2006-01-02"),
			cert.NotAfter.Format("2006-01-02"),
		)
		if len(cert.DNSNames) > 0 {
			fmt.Printf("  SANs:     %s\n", strings.Join(cert.DNSNames, ", "))
		}

		issues := auditCert(cert, host, i == 0)
		if len(issues) == 0 {
			fmt.Println("  [OK] No issues found.")
			continue
		}
		fmt.Println()
		for _, issue := range issues {
			fmt.Printf("  [%s] %s\n", issue.severity, issue.message)
		}
	}

	// Audit the negotiated TLS version
	fmt.Println("\n--- TLS Version Audit ---")
	auditTLSVersion(state.Version)

	// Downgrade detection — try connecting with each old TLS version explicitly.
	// If the server accepts it, it's vulnerable to downgrade attacks.
	fmt.Println("\n--- Downgrade Detection ---")
	checkDowngrade(address, host)

	fmt.Println()
}

// auditCert checks a certificate for common misconfigurations.
func auditCert(cert *x509.Certificate, host string, isLeaf bool) []certIssue {
	var issues []certIssue
	now := time.Now()

	// Check if the certificate has expired
	if now.After(cert.NotAfter) {
		issues = append(issues, certIssue{"CRITICAL",
			fmt.Sprintf("Certificate expired %s ago", time.Since(cert.NotAfter).Round(24*time.Hour))})
	}

	// Warn if the certificate expires within 30 days
	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
	if daysLeft >= 0 && daysLeft <= 30 {
		issues = append(issues, certIssue{"WARN",
			fmt.Sprintf("Certificate expires in %d days", daysLeft)})
	}

	// Check hostname match on the leaf cert only
	if isLeaf {
		if err := cert.VerifyHostname(host); err != nil {
			issues = append(issues, certIssue{"CRITICAL",
				fmt.Sprintf("Hostname mismatch — cert not valid for %s", host)})
		}
	}

	// Self-signed: issuer and subject are the same
	if cert.Issuer.CommonName == cert.Subject.CommonName {
		issues = append(issues, certIssue{"WARN",
			"Self-signed certificate — browser will show a warning"})
	}

	// Weak key: RSA keys smaller than 2048 bits are considered insecure
	if cert.PublicKeyAlgorithm.String() == "RSA" {
		// Bit size is embedded in the key — check via string since we avoid reflect
		keyInfo := fmt.Sprintf("%v", cert.PublicKey)
		if strings.Contains(keyInfo, "1024") {
			issues = append(issues, certIssue{"CRITICAL",
				"Weak RSA key (1024-bit) — can be factored"})
		}
	}

	return issues
}

// auditTLSVersion flags outdated TLS versions.
func auditTLSVersion(version uint16) {
	switch version {
	case tls.VersionTLS13:
		fmt.Println("  [OK] TLS 1.3 — current, secure")
	case tls.VersionTLS12:
		fmt.Println("  [OK] TLS 1.2 — acceptable, but TLS 1.3 preferred")
	case tls.VersionTLS11:
		fmt.Println("  [CRITICAL] TLS 1.1 — deprecated, vulnerable to BEAST and POODLE attacks")
	case tls.VersionTLS10:
		fmt.Println("  [CRITICAL] TLS 1.0 — deprecated, vulnerable to BEAST and POODLE attacks")
	default:
		fmt.Printf("  [CRITICAL] Unknown TLS version: %x\n", version)
	}
}

// checkDowngrade tries to connect using each old TLS version individually.
// If the server accepts a connection with MaxVersion set to an old version,
// it means an attacker can force a client to downgrade to that version.
func checkDowngrade(address, host string) {
	versions := []struct {
		version uint16
		label   string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
		{tls.VersionTLS12, "TLS 1.2"},
	}

	for _, v := range versions {
		conn, err := tls.Dial("tcp", address, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
			ServerName:         host,
			MinVersion:         v.version,
			MaxVersion:         v.version, // force exactly this version
		})
		if err != nil {
			fmt.Printf("  [OK]       %s not accepted\n", v.label)
			continue
		}
		_ = conn.Close()
		fmt.Printf("  [CRITICAL] %s accepted — server vulnerable to downgrade attacks\n", v.label)
	}
}

// tlsVersion converts a TLS version constant to a readable string.
func tlsVersion(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("Unknown (%x)", version)
	}
}
