package hostratelimit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// EvictAll must not hold the pool's forget lock while it calls into the cache:
// the cache's expiry goroutine holds the cache lock while it runs the eviction
// callback, and the callback takes the forget lock, so the two would deadlock.
func TestEvictAllDoesNotDeadlockWithExpiry(t *testing.T) {
	options := &types.Options{RateLimit: 100, RateLimitDuration: time.Second}
	pool := NewPerHostRateLimitPool(4096, time.Millisecond, time.Hour, options)

	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(2 * time.Second)
		for i := 0; time.Now().Before(deadline); i++ {
			for j := 0; j < 2000; j++ {
				_, _ = pool.GetOrCreate(fmt.Sprintf("host-%d-%d.example:80", i, j))
			}
			time.Sleep(time.Duration(i%3) * 500 * time.Microsecond)
			pool.EvictAll()
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("EvictAll deadlocked against the cache's expiry goroutine")
	}
}

// A host the cache removes on its own while EvictAll runs (the expiry goroutine
// does that) must not leave EvictAll's release behind: the next limiter for that
// host is evicted on capacity into the tail, keeps its waiter and comes back
// with its spent window.
func TestEvictionDuringEvictAllDoesNotReleaseTheNextLimiter(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	for i := 0; i < 30; i++ {
		pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, options)

		_, err := pool.GetOrCreate("a.example:80")
		require.NoError(t, err)

		// Hold forgetMu so EvictAll stops after it has looked at the live hosts,
		// then remove a while it waits, as the expiry goroutine would. Both the
		// removal's callback and EvictAll now wait on forgetMu, in either order.
		pool.forgetMu.Lock()
		evicted := make(chan struct{})
		go func() { pool.EvictAll(); close(evicted) }()
		time.Sleep(5 * time.Millisecond)
		removed := make(chan struct{})
		go func() { pool.cache.Remove("a.example:80"); close(removed) }()
		time.Sleep(5 * time.Millisecond)
		pool.forgetMu.Unlock()
		<-removed
		<-evicted

		limiter, err := pool.GetOrCreate("a.example:80")
		require.NoError(t, err)
		limiter.Take()
		ctx, cancel := context.WithCancel(context.Background())
		waited := make(chan error, 1)
		go func() { waited <- limiter.Wait(ctx) }()
		require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, 5*time.Second, time.Millisecond)

		_, err = pool.GetOrCreate("b.example:80")
		require.NoError(t, err)

		require.False(t, limiter.isStopped(), "round %d: a capacity eviction does not release the limiter", i)
		restored, err := pool.GetOrCreate("a.example:80")
		require.NoError(t, err)
		require.Same(t, limiter, restored, "round %d: the host gets its limiter back with its spent window", i)

		cancel()
		require.ErrorIs(t, <-waited, context.Canceled, "round %d: the waiter keeps waiting on its own budget", i)
		pool.Close()
	}
}
