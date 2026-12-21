package hostratelimit

import (
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// A host whose limiter is evicted from the bounded pool used to get a fresh
// window the next time it was seen, so a scan against more hosts than the pool
// remembers quietly stopped rate limiting those hosts.
func TestReturningHostKeepsItsSpentBudget(t *testing.T) {
	options := &types.Options{RateLimit: 2, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	first, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	first.Take()
	first.Take()
	require.Less(t, first.limiter.Tokens(), 0.001, "the host has spent its window")

	// A second host fills the size-one pool and evicts the first.
	_, err = pool.GetOrCreate("b.example:80")
	require.NoError(t, err)

	second, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	require.Same(t, first, second, "the returning host keeps the limiter it had")
	require.Less(t, second.limiter.Tokens(), 0.001, "the host must not get a fresh window")
}
