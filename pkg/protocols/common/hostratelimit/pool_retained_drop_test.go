package hostratelimit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// A request that is already waiting on a host's limiter keeps the budget it is
// waiting for when the host leaves the retained tail. Stopping the limiter on
// the way out failed that request with ErrLimiterStopped and stopped its
// template, which is not what a bounded tail is for: the limiter's context
// comes from context.Background(), so dropping it costs nothing.
func TestDroppedTailEntryKeepsItsWaiter(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("x.example:80")
	require.NoError(t, err)
	limiter.Take()
	require.Less(t, limiter.limiter.Tokens(), 0.001, "the host has spent its window")

	ctx, cancel := context.WithCancel(context.Background())
	waited := make(chan error, 1)
	go func() { waited <- limiter.Wait(ctx) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, 5*time.Second, time.Millisecond,
		"the waiter holds the admission slot and waits for the budget")

	// Evict x into the size-one tail, then overflow the tail twice over, so the
	// entry is dropped rather than kept.
	for _, host := range []string{"a", "b", "c", "d"} {
		_, err := pool.GetOrCreate(host + ".example:80")
		require.NoError(t, err)
	}
	pool.retained.mu.Lock()
	_, kept := pool.retained.items["x.example:80"]
	pool.retained.mu.Unlock()
	require.False(t, kept, "the host was dropped out of the tail by the churn")

	select {
	case err := <-waited:
		t.Fatalf("the waiter lost its budget when its host left the retained tail: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	cancel()
	require.ErrorIs(t, <-waited, context.Canceled, "the waiter is still waiting on its own budget")
}

// Shrinking the pool drops retained limiters too, and their waiters keep the
// budget they are waiting for.
func TestResizeKeepsTheWaiterOfADroppedLimiter(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(4, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	limiter.Take()

	ctx, cancel := context.WithCancel(context.Background())
	waited := make(chan error, 1)
	go func() { waited <- limiter.Wait(ctx) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, 5*time.Second, time.Millisecond)

	for i := 0; i < 5; i++ {
		_, err := pool.GetOrCreate(fmt.Sprintf("host-%d.example:80", i))
		require.NoError(t, err)
	}
	pool.Resize(1)

	select {
	case err := <-waited:
		t.Fatalf("the waiter lost its budget when the tail shrank: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	cancel()
	require.ErrorIs(t, <-waited, context.Canceled)
}

// Dropping an entry out of the tail leaves its limiter running; only an
// explicit eviction or EvictAll releases one.
func TestDroppedTailLimiterIsNotStopped(t *testing.T) {
	tail := newRetainedBudgets(1)

	first, err := newPerHostRateLimiter(&types.Options{RateLimit: 1, RateLimitDuration: time.Hour})
	require.NoError(t, err)
	second, err := newPerHostRateLimiter(&types.Options{RateLimit: 1, RateLimitDuration: time.Hour})
	require.NoError(t, err)
	third, err := newPerHostRateLimiter(&types.Options{RateLimit: 1, RateLimitDuration: time.Hour})
	require.NoError(t, err)

	tail.add("a.example:80", &rateLimitEntry{limiter: first, createdAt: time.Now()})
	tail.add("b.example:80", &rateLimitEntry{limiter: second, createdAt: time.Now()})
	require.False(t, first.isStopped(), "an entry that leaves the tail keeps serving its waiter")

	tail.resize(0)
	require.False(t, second.isStopped(), "shrinking the tail drops an entry without stopping it")

	tail.add("c.example:80", &rateLimitEntry{limiter: third, createdAt: time.Now()})
	require.Zero(t, tail.len())
	require.False(t, third.isStopped(), "a tail that keeps nothing still leaves the limiter running")
}

// A request can outlive its host entry's lifetime: the entry waits in the
// retained tail while the request is still waiting for the budget it was
// promised, and the lifetime runs out before the host comes back. Stopping the
// limiter there fails that request with ErrLimiterStopped and stops its
// template, so an expired entry is dropped without being stopped.
func TestExpiredRetainedEntryKeepsItsWaiter(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("x.example:80")
	require.NoError(t, err)
	limiter.Take()
	require.Less(t, limiter.limiter.Tokens(), 0.001, "the host has spent its window")

	ctx, cancel := context.WithCancel(context.Background())
	waited := make(chan error, 1)
	go func() { waited <- limiter.Wait(ctx) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, 5*time.Second, time.Millisecond,
		"the waiter holds the admission slot and waits for the budget")

	// Evict x into the size-one tail, then let its lifetime run out and bring the
	// host back: the tail entry is expired when it is taken.
	_, err = pool.GetOrCreate("other.example:80")
	require.NoError(t, err)
	pool.retained.mu.Lock()
	_, kept := pool.retained.items["x.example:80"]
	pool.retained.mu.Unlock()
	require.True(t, kept, "the host is waiting in the retained tail")

	// Age the retained entry itself rather than the clock: the constructor ties the
	// cache TTL to the smaller of the idle time and the lifetime, so a short
	// lifetime would let the live entry expire and displace the one this test is
	// about before the lookup reaches it.
	pool.retained.mu.Lock()
	pool.retained.items["x.example:80"].createdAt = time.Now().Add(-2 * time.Hour)
	pool.retained.mu.Unlock()

	_, err = pool.GetOrCreate("x.example:80")
	require.NoError(t, err)

	select {
	case err := <-waited:
		t.Fatalf("the waiter lost its budget when its entry expired: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	cancel()
	require.ErrorIs(t, <-waited, context.Canceled, "the waiter is still waiting on its own budget")
}

// EvictAll releases a limiter waiting in the tail even when a live host is purged
// next to it: the purge must not retain that host, displace the tail entry and
// leave its waiter running after the release.
func TestEvictAllReleasesAWaitingTailEntry(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(2, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("x.example:80")
	require.NoError(t, err)
	limiter.Take()

	ctx, cancel := context.WithCancel(context.Background())
	waited := make(chan error, 1)
	go func() { waited <- limiter.Wait(ctx) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, 5*time.Second, time.Millisecond,
		"the waiter holds the admission slot and waits for the budget")

	// Overflow the pool so x is evicted into the tail and one host stays live.
	for _, host := range []string{"a", "b"} {
		_, err := pool.GetOrCreate(host + ".example:80")
		require.NoError(t, err)
	}
	pool.retained.mu.Lock()
	_, kept := pool.retained.items["x.example:80"]
	pool.retained.mu.Unlock()
	require.True(t, kept, "the host waits in the retained tail")

	pool.EvictAll()

	select {
	case err := <-waited:
		require.ErrorIs(t, err, ErrLimiterStopped, "EvictAll releases the tail's waiter")
	case <-time.After(200 * time.Millisecond):
		t.Fatal("the waiter kept its budget after EvictAll")
	}

	cancel()
}
