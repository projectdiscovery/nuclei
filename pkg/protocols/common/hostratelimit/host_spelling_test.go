package hostratelimit

import (
	"testing"

	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestNormalizeHostPortSpellingsOfOneHost pins every spelling of one host that
// the key has to fold into a single bucket. The list exists so the next spelling
// that turns up has an obvious place to go instead of becoming a new key.
func TestNormalizeHostPortSpellingsOfOneHost(t *testing.T) {
	tests := []struct {
		name   string
		inputs []string
		want   string
	}{
		{
			name:   "case",
			inputs: []string{"http://example.com/x", "http://EXAMPLE.COM/x", "HTTP://Example.Com/x"},
			want:   "example.com:80",
		},
		{
			name:   "scheme default port",
			inputs: []string{"https://example.com", "https://example.com:443"},
			want:   "example.com:443",
		},
		{
			name:   "trailing dot",
			inputs: []string{"http://example.com/x", "http://example.com./x", "example.com.", "http://EXAMPLE.com."},
			want:   "example.com:80",
		},
		{
			name:   "userinfo",
			inputs: []string{"http://user:pass@example.com/x", "http://example.com/x"},
			want:   "example.com:80",
		},
		{
			name:   "ipv6 brackets and form",
			inputs: []string{"http://[::1]:8080/x", "[::1]:8080", "http://[0:0:0:0:0:0:0:1]:8080"},
			want:   "[::1]:8080",
		},
		{
			name:   "ipv6 zone keeps its case",
			inputs: []string{"http://[fe80::1%25Eth0]:80", "http://[FE80::1%25Eth0]:80"},
			want:   "[fe80::1%Eth0]:80",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, input := range test.inputs {
				require.Equal(t, test.want, NormalizeHostPort(input), "input %q", input)
			}
		})
	}
}

// TestPerHostRateLimitPoolTreatsTrailingDotAsOneHost is the consequence the key
// exists for: a target list holding both spellings of a host must draw on one
// per-host budget. Two buckets means twice the request rate at a host that
// asked for one.
func TestPerHostRateLimitPoolTreatsTrailingDotAsOneHost(t *testing.T) {
	opts := &types.Options{RateLimit: 2, RateLimitDuration: time.Second}
	pool := NewPerHostRateLimitPool(16, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	plain, err := pool.GetOrCreate("http://budget.example.com/")
	require.NoError(t, err)
	dotted, err := pool.GetOrCreate("http://budget.example.com./")
	require.NoError(t, err)

	require.Equal(t, 1, pool.Size(), "both spellings of one host must share one limiter")
	require.Same(t, plain, dotted, "both spellings must return the same limiter")
}
