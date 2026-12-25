package hostratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// A live entry whose lifetime runs out while a request waits on it is replaced
// without stopping its limiter, so that request keeps the budget it waits for.
func TestExpiredLiveEntryKeepsItsWaiter(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(4, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("x.example:80")
	require.NoError(t, err)
	limiter.Take()

	ctx, cancel := context.WithCancel(context.Background())
	waited := make(chan error, 1)
	go func() { waited <- limiter.Wait(ctx) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, 5*time.Second, time.Millisecond,
		"the waiter holds the admission slot and waits for the budget")

	entry, ok := pool.cache.Peek("x.example:80")
	require.True(t, ok)
	entry.createdAt = time.Now().Add(-2 * time.Hour)

	replacement, err := pool.GetOrCreate("x.example:80")
	require.NoError(t, err)
	require.NotSame(t, limiter, replacement, "an expired live entry is replaced")
	require.False(t, limiter.isStopped(), "the expired limiter is dropped without being stopped")
	require.Equal(t, 0, pool.retained.len(), "the expired limiter is not kept in the tail")

	pool.forgetMu.Lock()
	require.Empty(t, pool.dropping, "the drop marker is consumed")
	pool.forgetMu.Unlock()

	select {
	case err := <-waited:
		t.Fatalf("the waiter lost its budget when its entry expired: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	require.ErrorIs(t, <-waited, context.Canceled)
}

// Resize to zero or less makes the live pool unbounded and keeps the tail, so a
// host waiting there keeps the window it has spent.
func TestResizeToUnboundedKeepsTheTail(t *testing.T) {
	options := &types.Options{RateLimit: 2, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	limiter.Take()
	limiter.Take()
	_, err = pool.GetOrCreate("b.example:80")
	require.NoError(t, err)

	pool.Resize(0)

	restored, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	require.Same(t, limiter, restored, "the host in the tail keeps its limiter")
	require.Less(t, restored.limiter.Tokens(), 0.001, "and the window it has spent")
}
