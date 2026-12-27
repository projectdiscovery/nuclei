package hostratelimit

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestPerHostRateLimitPoolDoesNotCreateGoroutinePerHost ensures a large target
// set does not create one fixed-window refill goroutine for every host.
func TestPerHostRateLimitPoolDoesNotCreateGoroutinePerHost(t *testing.T) {
	opts := &types.Options{RateLimit: 100, RateLimitDuration: time.Second}
	pool := NewPerHostRateLimitPool(1024, time.Hour, time.Hour, opts)

	runtime.GC()
	base := runtime.NumGoroutine()

	const n = 500
	for i := 0; i < n; i++ {
		_, err := pool.GetOrCreate(fmt.Sprintf("http://host%d.example.com:443", i))
		require.NoError(t, err)
	}
	require.Equal(t, n, pool.Size())
	runtime.Gosched()
	require.LessOrEqual(t, runtime.NumGoroutine()-base, 5,
		"host limiters must not create O(hosts) background goroutines")

	pool.Close()
	require.Equal(t, 0, pool.Size(), "Close must empty the pool")
}

func TestPerHostRateLimitPoolSmoothsLowRates(t *testing.T) {
	opts := &types.Options{RateLimit: 50, RateLimitDuration: time.Second}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("https://smooth.example.com")
	require.NoError(t, err)
	started := time.Now()
	for range 51 {
		limiter.Take()
	}
	require.Less(t, time.Since(started), 500*time.Millisecond,
		"the first request beyond the initial bucket should be continuously refilled, not wait for a fixed window")
}

func TestPerHostRateLimitCancellationReleasesReservation(t *testing.T) {
	opts := &types.Options{RateLimit: 1, RateLimitDuration: 300 * time.Millisecond}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("https://cancel.example.com")
	require.NoError(t, err)
	require.NoError(t, limiter.Wait(context.Background()))

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- limiter.Wait(ctx) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)

	started := time.Now()
	require.NoError(t, limiter.Wait(context.Background()))
	require.Less(t, time.Since(started), 450*time.Millisecond)
}

func TestPerHostRateLimitCancellationAdvancesQueuedWaiter(t *testing.T) {
	opts := &types.Options{RateLimit: 1, RateLimitDuration: 500 * time.Millisecond}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("https://queue.example.com")
	require.NoError(t, err)
	require.NoError(t, limiter.Wait(context.Background()))

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstResult := make(chan error, 1)
	go func() { firstResult <- limiter.Wait(firstCtx) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, time.Second, time.Millisecond)

	secondResult := make(chan error, 1)
	started := time.Now()
	go func() { secondResult <- limiter.Wait(context.Background()) }()
	cancelFirst()

	require.ErrorIs(t, <-firstResult, context.Canceled)
	require.NoError(t, <-secondResult)
	require.Less(t, time.Since(started), 850*time.Millisecond)
}

func TestPerHostRateLimitStopReleasesWaitersWithoutError(t *testing.T) {
	opts := &types.Options{RateLimit: 1, RateLimitDuration: time.Second}
	limiter, err := newPerHostRateLimiter(opts)
	require.NoError(t, err)
	require.NoError(t, limiter.Wait(context.Background()))

	result := make(chan error, 1)
	go func() { result <- limiter.Wait(context.Background()) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, time.Second, time.Millisecond)
	limiter.Stop()

	require.NoError(t, <-result)
	require.NoError(t, limiter.Wait(context.Background()))
}

func TestPerHostRateLimiterZeroValueIsUnlimited(t *testing.T) {
	var limiter PerHostRateLimiter
	require.NoError(t, limiter.Wait(context.Background()))
	require.True(t, limiter.CanTake())
	limiter.Stop()
}

func TestPerHostRateLimiterRetainsMutableLimitAPI(t *testing.T) {
	limiter, err := newPerHostRateLimiter(&types.Options{RateLimit: 2, RateLimitDuration: time.Second})
	require.NoError(t, err)
	t.Cleanup(limiter.Stop)

	require.Equal(t, uint(2), limiter.GetLimit())
	limiter.SetLimit(4)
	limiter.SetDuration(2 * time.Second)
	require.Equal(t, uint(4), limiter.GetLimit())
	require.NoError(t, limiter.Wait(context.Background()))

	unlimited, err := newPerHostRateLimiter(nil)
	require.NoError(t, err)
	t.Cleanup(unlimited.Stop)
	require.Equal(t, uint(^uint32(0)), unlimited.GetLimit())
	unlimited.SetLimit(2)
	require.Equal(t, uint(2), unlimited.GetLimit())
	require.NoError(t, unlimited.Wait(context.Background()))
}

func TestPerHostRateLimiterImmediateWaitHasBoundedAllocations(t *testing.T) {
	limiter, err := newPerHostRateLimiter(&types.Options{RateLimit: 100, RateLimitDuration: time.Second})
	require.NoError(t, err)
	t.Cleanup(limiter.Stop)

	allocations := testing.AllocsPerRun(10, func() {
		if waitErr := limiter.Wait(context.Background()); waitErr != nil {
			t.Fatal(waitErr)
		}
	})
	require.LessOrEqual(t, allocations, float64(1))
}

func TestPerHostRateLimitEvictionKeepsInflightWaitValid(t *testing.T) {
	opts := &types.Options{RateLimit: 1, RateLimitDuration: 100 * time.Millisecond}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("https://first.example.com")
	require.NoError(t, err)
	require.NoError(t, limiter.Wait(context.Background()))

	result := make(chan error, 1)
	go func() { result <- limiter.Wait(context.Background()) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, time.Second, time.Millisecond)

	_, err = pool.GetOrCreate("https://second.example.com")
	require.NoError(t, err)
	require.NoError(t, <-result)
}

func TestUnboundedPerHostRateLimitPoolRetainsBudgetsBeyondDefaultCapacity(t *testing.T) {
	opts := &types.Options{RateLimit: 10, RateLimitDuration: time.Second}
	pool := NewPerHostRateLimitPool(0, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	first, err := pool.GetOrCreate("https://first.example.com")
	require.NoError(t, err)
	for i := 0; i < 2048; i++ {
		_, err = pool.GetOrCreate(fmt.Sprintf("https://host%d.example.com", i))
		require.NoError(t, err)
	}
	again, err := pool.GetOrCreate("https://first.example.com")
	require.NoError(t, err)

	require.Same(t, first, again, "large scans must not receive a fresh host budget after table churn")
	require.Equal(t, 2049, pool.Size())
	require.Zero(t, pool.Stats().Evictions)
}

func TestPerHostRateLimitPoolRejectsNegativeSettings(t *testing.T) {
	tests := []struct {
		name    string
		options *types.Options
	}{
		{name: "rate", options: &types.Options{RateLimit: -1, RateLimitDuration: time.Second}},
		{name: "duration", options: &types.Options{RateLimit: 1, RateLimitDuration: -time.Second}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, test.options)
			t.Cleanup(pool.Close)

			limiter, err := pool.GetOrCreate("https://invalid.example.com")
			require.Error(t, err)
			require.Nil(t, limiter)
			require.Zero(t, pool.Size())
		})
	}
}

func TestPerHostRateLimitPoolCloseReturnsErrPoolClosed(t *testing.T) {
	opts := &types.Options{RateLimit: 1, RateLimitDuration: time.Second}
	pool := NewPerHostRateLimitPool(4, time.Hour, time.Hour, opts)
	pool.Close()

	limiter, err := pool.GetOrCreate("https://closed.example.com")
	require.ErrorIs(t, err, ErrPoolClosed)
	require.Nil(t, limiter)
	require.Zero(t, pool.Size())
}

func TestPerHostRateLimitPoolConcurrentCloseAndGetOrCreate(t *testing.T) {
	for range 20 {
		opts := &types.Options{RateLimit: 1, RateLimitDuration: 5 * time.Second}
		pool := NewPerHostRateLimitPool(16, time.Hour, time.Hour, opts)

		const workers = 16
		var wg sync.WaitGroup
		wg.Add(workers + 1)
		for w := range workers {
			go func(id int) {
				defer wg.Done()
				limiter, err := pool.GetOrCreate(fmt.Sprintf("https://race-%d.example.com", id))
				if err != nil {
					require.ErrorIs(t, err, ErrPoolClosed)
					return
				}
				// Consume the burst and queue a second Wait; Close must release it promptly.
				_ = limiter.Wait(context.Background())
				done := make(chan error, 1)
				go func() { done <- limiter.Wait(context.Background()) }()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(2 * time.Second):
					t.Errorf("queued waiter on limiter %d did not unblock on Close", id)
				}
			}(w)
		}
		go func() {
			defer wg.Done()
			runtime.Gosched()
			pool.Close()
		}()
		wg.Wait()
	}
}

func TestPerHostRateLimitPoolCapacityEvictionPreservesRateAndEvictAllReleasesWaiters(t *testing.T) {
	opts := &types.Options{RateLimit: 1, RateLimitDuration: 2 * time.Second}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	evictedLimiter, err := pool.GetOrCreate("https://evicted.example.com")
	require.NoError(t, err)
	require.NoError(t, evictedLimiter.Wait(context.Background()))

	waitDone := make(chan error, 1)
	go func() { waitDone <- evictedLimiter.Wait(context.Background()) }()
	require.Eventually(t, func() bool { return len(evictedLimiter.admission) == 1 }, time.Second, time.Millisecond)

	// Capacity eviction removes evicted.example.com from the LRU, but must NOT stop it.
	_, err = pool.GetOrCreate("https://other.example.com")
	require.NoError(t, err)
	require.Equal(t, uint64(1), pool.Stats().Evictions)

	select {
	case err := <-waitDone:
		t.Fatalf("capacity eviction should not release queued waiter early (got %v)", err)
	case <-time.After(100 * time.Millisecond):
	}

	// EvictAll must stop both cached and previously evicted limiters, releasing the waiter.
	pool.EvictAll()
	select {
	case err := <-waitDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("EvictAll did not release waiter on previously evicted limiter")
	}
}

func TestPerHostRateLimitPoolTTLEvictionAndEvictAllReleasesWaiters(t *testing.T) {
	opts := &types.Options{RateLimit: 1, RateLimitDuration: 2 * time.Second}
	pool := NewPerHostRateLimitPool(4, 30*time.Millisecond, 30*time.Millisecond, opts)
	t.Cleanup(pool.Close)

	const target = "https://ttl.example.com"
	limiter, err := pool.GetOrCreate(target)
	require.NoError(t, err)
	require.NoError(t, limiter.Wait(context.Background()))

	waitDone := make(chan error, 1)
	go func() { waitDone <- limiter.Wait(context.Background()) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, time.Second, time.Millisecond)

	// Wait for the cache to remove the entry, not just for its TTL to expire.
	require.Eventually(t, func() bool {
		return !pool.cache.Contains(NormalizeHostPort(target))
	}, time.Second, time.Millisecond)
	_, err = pool.GetOrCreate("https://fresh.example.com")
	require.NoError(t, err)

	// Waiter should still be rate-limited until EvictAll.
	select {
	case err := <-waitDone:
		t.Fatalf("TTL eviction should not release queued waiter early (got %v)", err)
	case <-time.After(80 * time.Millisecond):
	}

	pool.EvictAll()
	select {
	case err := <-waitDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("EvictAll did not release waiter on TTL-evicted limiter")
	}
}
