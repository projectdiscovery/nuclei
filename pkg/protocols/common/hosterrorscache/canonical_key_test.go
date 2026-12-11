package hosterrorscache

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNormalizeCacheValueCanonicalizesHost covers #8753: two spellings of one
// endpoint must share a max-host-error bucket, or each spelling needs its own
// MaxHostError failures before the host is skipped.
func TestNormalizeCacheValueCanonicalizesHost(t *testing.T) {
	cache := New(3, DefaultMaxHostsCount, nil)

	pairs := [][2]string{
		{"http://example.com/", "http://EXAMPLE.com/"},
		{"https://Example.COM/path", "https://example.com/path"},
		{"http://[::1]:8080/", "http://[0:0:0:0:0:0:0:1]:8080/"},
		{"http://[::1]/", "http://[0:0:0:0:0:0:0:1]/"},
		{"http://Example.com:8080/", "http://example.com:8080/"},
	}

	for _, pair := range pairs {
		require.Equal(t, cache.NormalizeCacheValue(pair[0]), cache.NormalizeCacheValue(pair[1]),
			"%s and %s must share one key", pair[0], pair[1])
	}
}
