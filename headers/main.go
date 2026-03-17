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
	for _, c := range securityHeaders {
		value := resp.Header.Get(c.header)
		if value == "" {
			fmt.Printf("  [MISSING] %s\n", c.header)
			fmt.Printf("            Risk:    %s\n", c.risk)
			fmt.Printf("            Fix:     %s: %s\n\n", c.header, c.example)
			issues++
		} else if c.header == "Server" {
			// Server header present is always a finding — it leaks software info.
			// A hardened server should omit it entirely or return a generic value.
			fmt.Printf("  [EXPOSED] %s: %s\n", c.header, value)
			fmt.Printf("            Risk:    %s\n", c.risk)
			fmt.Printf("            Fix:     Remove or set to a generic value\n\n")
			issues++
		} else {
			fmt.Printf("  [OK]      %s: %s\n", c.header, value)
		}
	}

	fmt.Printf("Done. %d issue(s) found.\n", issues)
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
