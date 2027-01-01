package protocols

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

func pinnedContext(input, ip string) context.Context {
	//nolint:exhaustruct // only the input and its pinned address matter
	return contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: input, CustomIP: ip})
}

// A pause recorded for a pinned address stops requests to that address on its
// hostname, while another pinned address of the same hostname keeps going.
func TestRateLimitTakeUsesPinnedIP(t *testing.T) {
	limit := hostlimit.NewController(hostlimit.Config{MaxPause: 150 * time.Millisecond})
	//nolint:exhaustruct // only the per-host limit matters
	options := &ExecutorOptions{QueueHostLimit: limit}
	require.True(t, limit.Observe("10.0.0.2", 429, "1"))

	start := time.Now()
	require.NoError(t, options.RateLimitTakeContext(pinnedContext("https://example.com", "10.0.0.2"), "example.com:22"))
	assert.GreaterOrEqual(t, time.Since(start), 110*time.Millisecond, "the pause on 10.0.0.2 stopped the wait")

	other := time.Now()
	require.NoError(t, options.RateLimitTakeContext(pinnedContext("https://example.com", "10.0.0.1"), "example.com:22"))
	assert.Less(t, time.Since(other), 80*time.Millisecond, "another pinned address is not paused")
}

// The rate limit of a pinned target applies to its pinned address, so another
// address of the same hostname keeps its own rate.
func TestRateLimitTakeUsesPinnedIPRate(t *testing.T) {
	//nolint:exhaustruct // only the per-host limit matters
	options := &ExecutorOptions{QueueHostLimit: hostlimit.NewController(hostlimit.Config{MaxLimit: 5, MaxRate: 10})}
	pinned := pinnedContext("https://example.com", "10.0.0.2")

	start := time.Now()
	for range 6 {
		require.NoError(t, options.RateLimitTakeContext(pinned, "example.com:22"))
	}
	// 6 requests at 10 a second, the first one free
	assert.GreaterOrEqual(t, time.Since(start), 450*time.Millisecond)

	other := time.Now()
	require.NoError(t, options.RateLimitTakeContext(pinnedContext("https://example.com", "10.0.0.1"), "example.com:22"))
	assert.Less(t, time.Since(other), 50*time.Millisecond, "each pinned address has its own rate")
}

// A successful dial on a pinned target raises the pinned address's limit, not
// the hostname's, so the scheduler gates the target on the state it observes.
func TestHostBackoffObserveDialUsesPinnedIP(t *testing.T) {
	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 5})
	//nolint:exhaustruct // only the per-host limit matters
	options := &ExecutorOptions{QueueHostLimit: limit}
	pinned := pinnedContext("https://example.com", "10.0.0.2")

	options.HostBackoffObserveDialContext(pinned, "example.com:22", nil)
	assert.Equal(t, 3, limit.Limit("10.0.0.2"), "the opened dial raised the pinned address state")
	assert.Equal(t, hostlimit.DefaultInitialLimit, limit.Limit("example.com"), "the hostname state was untouched")

	options.HostBackoffObserveDialContext(pinned, "example.com:22", errors.New("refused"))
	assert.Equal(t, 3, limit.Limit("10.0.0.2"), "a failed dial is no answer")
}

// Under the queue scheduler every protocol's requests take the host's rate:
// -rl applies per host to network, dns, ssl and javascript requests too.
func TestRateLimitTakeUsesTheHostLimit(t *testing.T) {
	//nolint:exhaustruct // only the per-host limit matters
	options := &ExecutorOptions{QueueHostLimit: hostlimit.NewController(hostlimit.Config{MaxLimit: 5, MaxRate: 10})}
	start := time.Now()
	for range 6 {
		require.NoError(t, options.RateLimitTakeContext(context.Background(), "10.0.0.1:22"))
	}
	// 6 requests at 10 a second, the first one free
	assert.GreaterOrEqual(t, time.Since(start), 450*time.Millisecond)

	other := time.Now()
	require.NoError(t, options.RateLimitTakeContext(context.Background(), "10.0.0.2:22"))
	assert.Less(t, time.Since(other), 50*time.Millisecond, "each host has its own rate")
}
