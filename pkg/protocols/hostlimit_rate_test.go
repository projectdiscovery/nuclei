package protocols

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

// Under the queue scheduler every protocol's requests take the host's rate:
// -rl applies per host to network, dns, ssl and javascript requests too.
func TestRateLimitTakeUsesTheHostLimit(t *testing.T) {
	//nolint:exhaustruct // only the per-host limit matters
	options := &ExecutorOptions{HostLimit: hostlimit.New(hostlimit.Config{MaxLimit: 5, MaxRate: 10})}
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
