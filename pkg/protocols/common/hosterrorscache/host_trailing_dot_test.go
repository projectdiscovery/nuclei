package hosterrorscache

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCacheKeepsTheFullyQualifiedSpellingApart pins that the error cache does
// not fold the trailing dot. A name with a trailing dot is resolved as absolute
// and the search domains are not applied to it, so with system-resolvers and a
// search domain configured, "host.example.com" and "host.example.com." can be
// two different endpoints: one of them failing must not drop the other for the
// rest of the scan. The per-host rate limit pool still folds them, because
// sharing a budget there only throttles.
func TestCacheKeepsTheFullyQualifiedSpellingApart(t *testing.T) {
	cache := New(2, DefaultMaxHostsCount, nil)
	t.Cleanup(cache.Close)

	err := errors.New("net/http: timeout awaiting response headers")

	cache.MarkFailed(protoType, newCtxArgs("http://host.example.com."), err)
	cache.MarkFailed(protoType, newCtxArgs("http://host.example.com."), err)

	require.True(t, cache.Check(protoType, newCtxArgs("http://host.example.com.")),
		"the spelling that failed twice must be skipped")
	require.False(t, cache.Check(protoType, newCtxArgs("http://host.example.com")),
		"the other spelling must still be tried")
}

// TestNormalizeCacheValueKeepsTheTrailingDot pins the key itself rather than the
// skip it produces: the bucket the fully qualified spelling counts its failures
// in is not the plain spelling's bucket, while case and IPv6 spelling still fold
// into one as before.
func TestNormalizeCacheValueKeepsTheTrailingDot(t *testing.T) {
	cache := New(30, DefaultMaxHostsCount, nil)
	t.Cleanup(cache.Close)

	plain := cache.NormalizeCacheValue("http://host.example.com")
	dotted := cache.NormalizeCacheValue("http://host.example.com.")

	require.Equal(t, "host.example.com:80", plain)
	require.Equal(t, "host.example.com.:80", dotted)
	require.NotEqual(t, plain, dotted, "the two spellings must be two buckets")
	require.Equal(t, dotted, cache.NormalizeCacheValue("http://HOST.example.com."),
		"case still folds into the same dotted bucket")
}
