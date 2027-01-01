package interactsh

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestNewResolvesTheCacheDefaults checks the zero value of Options. Callers that
// build it by hand leave the cache fields at zero, and gcache panics on a cache
// size below 1, so New has to turn those zeros into the defaults before anything
// is built.
func TestNewResolvesTheCacheDefaults(t *testing.T) {
	client, err := New(&Options{})
	require.NoError(t, err)
	require.Equal(t, defaultCacheSize, client.options.CacheSize)
	require.Equal(t, defaultEviction, client.eviction)
	require.Equal(t, defaultPollDuration, client.pollDuration)

	// building the caches used to panic with "gcache: Cache size <= 0"
	require.NotPanics(t, client.initializeCaches)
	require.NotNil(t, client.requests)
}

// TestNewRefusesNegativeCacheValues checks that a negative cache value is named
// and refused instead of reaching gcache, where a negative size panics and a
// negative eviction expires each registration as soon as it is stored.
func TestNewRefusesNegativeCacheValues(t *testing.T) {
	_, err := New(&Options{CacheSize: -1})
	require.ErrorContains(t, err, "-interactions-cache-size cannot be negative")

	_, err = New(&Options{Eviction: -time.Second})
	require.ErrorContains(t, err, "-interactions-eviction cannot be negative")

	_, err = New(&Options{PollDuration: -time.Second})
	require.ErrorContains(t, err, "-interactions-poll-duration cannot be negative")
}

// TestTheResolvedEvictionKeepsARegistration checks the data half of the same
// bug: with an eviction of zero, SetWithExpire stamps the entry with a deadline
// of now, so the registration of an out-of-band request is gone before its
// callback can arrive and the interaction is lost without a word.
func TestTheResolvedEvictionKeepsARegistration(t *testing.T) {
	client, err := New(&Options{})
	require.NoError(t, err)
	client.initializeCaches()

	require.NoError(t, client.requests.SetWithExpire("id", &RequestData{}, client.eviction))
	require.True(t, client.requests.Has("id"), "a registration has to outlive the call that stored it")
}
