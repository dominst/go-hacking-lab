package main

import (
	"net/http"
	"testing"
)

func findingFor(findings []finding, header string) (finding, bool) {
	for _, f := range findings {
		if f.check.header == header {
			return f, true
		}
	}
	return finding{}, false
}

func TestAuditReportsEveryHeader(t *testing.T) {
	findings := audit(http.Header{})
	if len(findings) != len(securityHeaders) {
		t.Fatalf("audit returned %d findings, want %d", len(findings), len(securityHeaders))
	}
}

func TestAuditMissingHeaderIsFinding(t *testing.T) {
	findings := audit(http.Header{})

	f, ok := findingFor(findings, "Content-Security-Policy")
	if !ok {
		t.Fatal("no finding for Content-Security-Policy")
	}
	if f.kind != kindMissing {
		t.Errorf("absent CSP: kind = %q, want %q", f.kind, kindMissing)
	}
}

func TestAuditPresentHeaderIsOK(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'self'")
	findings := audit(h)

	f, _ := findingFor(findings, "Content-Security-Policy")
	if f.kind != kindOK {
		t.Errorf("present CSP: kind = %q, want %q", f.kind, kindOK)
	}
	if f.value != "default-src 'self'" {
		t.Errorf("present CSP: value = %q, want %q", f.value, "default-src 'self'")
	}
}

// A Server header leaks software info, so its presence must be flagged...
func TestAuditServerPresentIsExposed(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx/1.25.3")
	findings := audit(h)

	f, _ := findingFor(findings, "Server")
	if f.kind != kindExposed {
		t.Errorf("present Server: kind = %q, want %q", f.kind, kindExposed)
	}
	if f.value != "nginx/1.25.3" {
		t.Errorf("present Server: value = %q, want %q", f.value, "nginx/1.25.3")
	}
}

// ...while its absence is the hardened state, not a missing-header finding.
func TestAuditServerAbsentIsOK(t *testing.T) {
	findings := audit(http.Header{})

	f, _ := findingFor(findings, "Server")
	if f.kind != kindOK {
		t.Errorf("absent Server: kind = %q, want %q", f.kind, kindOK)
	}
}
