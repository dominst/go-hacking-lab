package main

import (
	"net"
	"testing"
)

func TestHosts(t *testing.T) {
	tests := []struct {
		name      string
		cidr      string
		wantCount int
		wantFirst string
		wantLast  string
		wantErr   bool
	}{
		{
			name:      "/24 skips network and broadcast",
			cidr:      "192.168.1.0/24",
			wantCount: 254,
			wantFirst: "192.168.1.1",
			wantLast:  "192.168.1.254",
		},
		{
			name:      "/30 yields two usable hosts",
			cidr:      "10.0.0.0/30",
			wantCount: 2,
			wantFirst: "10.0.0.1",
			wantLast:  "10.0.0.2",
		},
		{
			name:    "invalid CIDR returns error",
			cidr:    "not-a-cidr",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := hosts(tt.cidr)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("hosts(%q) expected error, got nil", tt.cidr)
				}
				return
			}
			if err != nil {
				t.Fatalf("hosts(%q) unexpected error: %v", tt.cidr, err)
			}
			if len(got) != tt.wantCount {
				t.Errorf("hosts(%q) count = %d, want %d", tt.cidr, len(got), tt.wantCount)
			}
			if len(got) > 0 {
				if got[0] != tt.wantFirst {
					t.Errorf("first host = %q, want %q", got[0], tt.wantFirst)
				}
				if got[len(got)-1] != tt.wantLast {
					t.Errorf("last host = %q, want %q", got[len(got)-1], tt.wantLast)
				}
			}
		})
	}
}

func TestIncrement(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"192.168.1.1", "192.168.1.2"},
		{"192.168.1.255", "192.168.2.0"},
		{"10.0.0.255", "10.0.1.0"},
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.in).To4()
		if ip == nil {
			t.Fatalf("ParseIP(%q) returned nil", tt.in)
		}
		increment(ip)
		if ip.String() != tt.want {
			t.Errorf("increment(%q) = %q, want %q", tt.in, ip.String(), tt.want)
		}
	}
}
