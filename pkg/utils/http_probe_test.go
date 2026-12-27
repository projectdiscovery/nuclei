package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDetermineSchemeOrder(t *testing.T) {
	type testCase struct {
		input    string
		expected []string
	}

	tests := []testCase{
		// No port or uncommon ports should return https first
		{"example.com", []string{"https", "http"}},
		{"example.com:443", []string{"https", "http"}},
		{"127.0.0.1", []string{"https", "http"}},
		{"[fe80::1]:443", []string{"https", "http"}},
		// Common HTTP ports should return http first
		{"example.com:80", []string{"http", "https"}},
		{"example.com:8080", []string{"http", "https"}},
		{"127.0.0.1:80", []string{"http", "https"}},
		{"127.0.0.1:8080", []string{"http", "https"}},
		{"fe80::1", []string{"https", "http"}},
		{"[fe80::1]:80", []string{"http", "https"}},
		{"[fe80::1]:8080", []string{"http", "https"}},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			actual := DetermineSchemeOrder(tc.input)
			require.Equal(t, tc.expected, actual)
		})
	}
}

func TestDetermineSchemeOrderWithHighPorts(t *testing.T) {
	type testCase struct {
		input    string
		expected []string
	}

	tests := []testCase{
		// Ports > 1024 should return http first
		{"example.com:2048", []string{"http", "https"}},
		{"example.com:8081", []string{"http", "https"}},
		{"[fe80::1]:2048", []string{"http", "https"}},
		{"[fe80::1]:12345", []string{"http", "https"}},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			actual := DetermineSchemeOrder(tc.input)
			require.Equal(t, tc.expected, actual)
		})
	}
}

func TestDetermineSchemeOrderAmbiguousIPv6Literal(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{"::1:8065", []string{"https", "http"}},
		{"[::1]:8065", []string{"http", "https"}},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			actual := DetermineSchemeOrder(normalizeProbeInput(tc.input))
			require.Equal(t, tc.expected, actual)
		})
	}
}

func TestNormalizeProbeInput(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"::1:8065", "[::1:8065]"},
		{"fe80::1", "[fe80::1]"},
		{"fe80::1/status", "[fe80::1]/status"},
		{"2001:db8::1?x=1", "[2001:db8::1]?x=1"},
		{"fe80::1%eth0/status", "[fe80::1%25eth0]/status"},
		{"fe80::1%eth0", "[fe80::1%25eth0]"},
		{"fe80::1%12/status", "[fe80::1%2512]/status"},
		{"fe80::1%ab/status", "[fe80::1%25ab]/status"},
		{"[fe80::1%eth0]/status", "[fe80::1%25eth0]/status"},
		{"[fe80::1%25eth0]/status", "[fe80::1%25eth0]/status"},
		{"[fe80::1%12]/status", "[fe80::1%2512]/status"},
		{"fe80::1/path?next=http://example.com", "[fe80::1]/path?next=http://example.com"},
		{"http://example.com:80/path", "http://example.com:80/path"},
		{"[::1]/hello%20world", "[::1]/hello%20world"},
		{"[::1]?q=%20", "[::1]?q=%20"},
		{"[::1]:8065", "[::1]:8065"},
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"example.com:443", "example.com:443"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			actual := normalizeProbeInput(tc.input)
			require.Equal(t, tc.expected, actual)
		})
	}
}

func TestDetermineSchemeOrderWithPathQueryAndFragment(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{"example.com:80/login", []string{"http", "https"}},
		{"example.com:8080/api/v1", []string{"http", "https"}},
		{"example.com:8081/v1:check", []string{"http", "https"}},
		{"[::1]:8080/health", []string{"http", "https"}},
		{"example.com:8080?x=1", []string{"http", "https"}},
		{"example.com:8080#top", []string{"http", "https"}},
		{"example.com:443/api", []string{"https", "http"}},
		{"example.com/path:8080", []string{"https", "http"}},
		{"example.com?next=host:8080", []string{"https", "http"}},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			actual := DetermineSchemeOrder(tc.input)
			require.Equal(t, tc.expected, actual)
		})
	}
}
