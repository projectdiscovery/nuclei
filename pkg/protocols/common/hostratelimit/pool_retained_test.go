package hostratelimit

import (
	"fmt"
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

// A host that is evicted, restored and evicted again keeps its budget every
// time: the FIFO slot of a taken entry must not outlive it, or the next
// eviction deletes the limiter the host has just taken back.
func TestReturningHostKeepsItsBudgetAcrossRepeatedEvictions(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(2, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	a1, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	a1.Take()

	_, err = pool.GetOrCreate("b.example:80")
	require.NoError(t, err)
	_, err = pool.GetOrCreate("c.example:80")
	require.NoError(t, err)

	a2, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	require.Same(t, a1, a2, "the host takes its limiter back")

	// Churn the pool around it: this is where a stale FIFO slot used to drop
	// the limiter A had just taken back.
	_, err = pool.GetOrCreate("c.example:80")
	require.NoError(t, err)
	_, err = pool.GetOrCreate("b.example:80")
	require.NoError(t, err)

	a3, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	require.Same(t, a1, a3, "the host keeps its limiter across repeated evictions")
	require.Less(t, a3.limiter.Tokens(), 0.001, "and the budget it already spent")
}

// Forgetting one host must not disturb the budget another host is holding in
// the retained tail.
func TestEvictHostKeepsOtherRetainedBudgets(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	a, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	a.Take()

	// Filling the size-one pool retains A.
	_, err = pool.GetOrCreate("b.example:80")
	require.NoError(t, err)
	require.Equal(t, 1, pool.retained.len())

	// Forgetting B is about B only: A keeps its spent window.
	require.True(t, pool.EvictHost("b.example:80"))

	restored, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	require.Same(t, a, restored, "the other host keeps its limiter")
	require.Less(t, restored.limiter.Tokens(), 0.001)
}

// Shrinking the pool shrinks the retained tail with it.
func TestResizeShrinksTheRetainedTail(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(4, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	for i := 0; i < 6; i++ {
		_, err := pool.GetOrCreate(fmt.Sprintf("host-%d.example:80", i))
		require.NoError(t, err)
	}
	require.LessOrEqual(t, pool.retained.len(), 4)

	pool.Resize(1)
	require.LessOrEqual(t, pool.Size(), 1)
	require.LessOrEqual(t, pool.retained.len(), 1, "the retained tail follows the pool size")
}
