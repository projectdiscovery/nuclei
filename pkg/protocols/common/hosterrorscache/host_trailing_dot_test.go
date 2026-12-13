package hosterrorscache

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCacheTrailingDotSpellingsCountAsOneHost pins that the two spellings of one
// host share an error budget. The cache keys hosts through
// hostratelimit.NormalizeHostPort, so a target list holding both spellings used
// to give one host two entries and twice the tolerance before it was skipped.
func TestCacheTrailingDotSpellingsCountAsOneHost(t *testing.T) {
	cache := New(2, DefaultMaxHostsCount, nil)
	t.Cleanup(cache.Close)

	err := errors.New("net/http: timeout awaiting response headers")

	cache.MarkFailed(protoType, newCtxArgs("http://host.example.com"), err)
	cache.MarkFailed(protoType, newCtxArgs("http://host.example.com."), err)

	require.True(t, cache.Check(protoType, newCtxArgs("http://host.example.com")),
		"both spellings must count toward one host's error budget")
	require.True(t, cache.Check(protoType, newCtxArgs("http://host.example.com.")),
		"the fully qualified spelling must see the same entry")
}
