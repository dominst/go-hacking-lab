package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// check represents a single security header to look for.
type check struct {
	header  string
	risk    string // what an attacker can do if this header is missing
	example string // a safe default value
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: headers <url>")
		fmt.Println("Example: headers http://localhost")
		os.Exit(1)
	}

	target := os.Args[1]

	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Get(target)
	if err != nil {
		fmt.Printf("Request failed: %s\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	fmt.Printf("Headers for %s (%s)\n\n", target, resp.Status)

	// Print all response headers first so the user can see everything
	fmt.Println("--- Response Headers ---")
	for key, values := range resp.Header {
		fmt.Printf("  %s: %s\n", key, strings.Join(values, ", "))
	}

	// Audit security headers
	fmt.Println("\n--- Security Audit ---")
	issues := 0
	for _, f := range audit(resp.Header) {
		switch f.kind {
		case kindMissing:
			fmt.Printf("  [MISSING] %s\n", f.check.header)
			fmt.Printf("            Risk:    %s\n", f.check.risk)
			fmt.Printf("            Fix:     %s: %s\n\n", f.check.header, f.check.example)
			issues++
		case kindExposed:
			fmt.Printf("  [EXPOSED] %s: %s\n", f.check.header, f.value)
			fmt.Printf("            Risk:    %s\n", f.check.risk)
			fmt.Printf("            Fix:     Remove or set to a generic value\n\n")
			issues++
		default: // kindOK
			if f.value == "" {
				fmt.Printf("  [OK]      %s (not present)\n", f.check.header)
			} else {
				fmt.Printf("  [OK]      %s: %s\n", f.check.header, f.value)
			}
		}
	}

	fmt.Printf("Done. %d issue(s) found.\n", issues)
}

// finding kinds.
const (
	kindMissing = "missing"
	kindExposed = "exposed"
	kindOK      = "ok"
)

// finding is the audit result for a single header.
type finding struct {
	check check
	kind  string
	value string
}

// audit evaluates response headers against the security-header checklist.
//
// The Server header is special: its presence is a finding (it leaks software
// name and version), while its absence is the desired hardened state. Every
// other header is a finding when absent.
func audit(h http.Header) []finding {
	findings := make([]finding, 0, len(securityHeaders))
	for _, c := range securityHeaders {
		value := h.Get(c.header)
		switch {
		case c.header == "Server":
			if value == "" {
				findings = append(findings, finding{check: c, kind: kindOK})
			} else {
				findings = append(findings, finding{check: c, kind: kindExposed, value: value})
			}
		case value == "":
			findings = append(findings, finding{check: c, kind: kindMissing})
		default:
			findings = append(findings, finding{check: c, kind: kindOK, value: value})
		}
	}
	return findings
}

// securityHeaders is the list of headers we audit.
var securityHeaders = []check{
	{
		header:  "Strict-Transport-Security",
		risk:    "No HTTPS enforcement — traffic can be downgraded to HTTP (MITM)",
		example: "max-age=31536000; includeSubDomains",
	},
	{
		header:  "Content-Security-Policy",
		risk:    "No CSP — inline scripts allowed, XSS attacks are easier",
		example: "default-src 'self'",
	},
	{
		header:  "X-Frame-Options",
		risk:    "No clickjacking protection — page can be embedded in an iframe",
		example: "DENY",
	},
	{
		header:  "X-Content-Type-Options",
		risk:    "No MIME sniffing protection — browser may misinterpret file types",
		example: "nosniff",
	},
	{
		header:  "Referrer-Policy",
		risk:    "Full URL sent as referrer to third parties — leaks internal paths",
		example: "strict-origin-when-cross-origin",
	},
	{
		header:  "Permissions-Policy",
		risk:    "No feature restrictions — JS can access camera, mic, geolocation",
		example: "geolocation=(), microphone=(), camera=()",
	},
	{
		header:  "Server",
		risk:    "Server software and version exposed — aids targeted exploitation",
		example: "(should be absent or generic)",
	},
}
