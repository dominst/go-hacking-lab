package main

import (
	"reflect"
	"testing"
)

func TestParseWordlist(t *testing.T) {
	tests := []struct {
		name string
		data string
		want []string
	}{
		{
			name: "trims whitespace and drops blank lines",
			data: "admin\n  login  \n\n\tsecret\n",
			want: []string{"admin", "login", "secret"},
		},
		{
			name: "empty input yields nil",
			data: "\n\n   \n",
			want: nil,
		},
		{
			name: "single entry no trailing newline",
			data: "robots.txt",
			want: []string{"robots.txt"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseWordlist(tt.data)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseWordlist(%q) = %v, want %v", tt.data, got, tt.want)
			}
		})
	}
}
