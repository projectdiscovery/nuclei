package hostratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// Closing the pool while hosts are being created must not leave a live entry
// whose limiter is stopped.
func TestEvictAllDoesNotLeaveStoppedLiveEntries(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(2, time.Hour, time.Hour, options)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = pool.GetOrCreate(fmt.Sprintf("host-%d.example:80", i))
		}(i)
	}
	pool.EvictAll()
	wg.Wait()

	for _, key := range pool.cache.Keys() {
		entry, ok := pool.cache.Peek(key)
		require.True(t, ok)
		require.NotNil(t, entry)
		require.False(t, entry.limiter.isStopped(), "a live entry never holds a stopped limiter")
	}
	pool.Close()
}

// Explicit evictions, restores and pool-wide purges overlapping each other must
// never leave a live entry whose limiter is stopped, and never keep a stopped
// limiter in the retained tail.
func TestConcurrentEvictionKeepsLimitersLive(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(2, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				host := fmt.Sprintf("host-%d.example:80", (i+j)%5)
				if _, err := pool.GetOrCreate(host); err != nil {
					return
				}
				if j%7 == 0 {
					pool.EvictHost(host)
				}
				if j%17 == 0 {
					pool.EvictAll()
				}
			}
		}(i)
	}
	wg.Wait()

	for _, key := range pool.cache.Keys() {
		entry, ok := pool.cache.Peek(key)
		require.True(t, ok)
		require.NotNil(t, entry)
		require.False(t, entry.limiter.isStopped(), "live entry %s holds a stopped limiter", key)
	}
	pool.retained.mu.Lock()
	defer pool.retained.mu.Unlock()
	for host, entry := range pool.retained.items {
		require.False(t, entry.limiter.isStopped(), "retained entry %s is stopped", host)
	}
}

// Restoring a host evicts another one, and that eviction is counted.
func TestRestoreEvictionIsCounted(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	_, err := pool.GetOrCreate("a.example:80")
	require.NoError(t, err)
	_, err = pool.GetOrCreate("b.example:80")
	require.NoError(t, err)
	before := pool.Stats().Evictions

	// A comes back, which evicts B from the live pool.
	_, err = pool.GetOrCreate("a.example:80")
	require.NoError(t, err)

	require.Greater(t, pool.Stats().Evictions, before, "the eviction of B is counted")
}

// A Stop that lands while a request holds the admission slot leaves both the
// admission send and the cancellation ready, so the select can take either.
// The request must still be refused: with a token available, the reservation
// delay is zero and it would otherwise be admitted on a stopped limiter.
func TestStopRacingAdmissionDoesNotAdmitWithTokenAvailable(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	limiter, err := newPerHostRateLimiter(options)
	require.NoError(t, err)

	// The token is available, so admission does not block on the budget.
	require.Greater(t, limiter.limiter.Tokens(), 0.5)

	afterAdmissionHook = func() {
		afterAdmissionHook = nil
		limiter.Stop()
	}
	t.Cleanup(func() { afterAdmissionHook = nil })

	require.ErrorIs(t, limiter.Wait(t.Context()), ErrLimiterStopped)
}

// The same shape after the wait: a timer and a cancellation that are both ready
// must not resolve to admission.
func TestStopDuringWaitDoesNotAdmit(t *testing.T) {
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	limiter, err := newPerHostRateLimiter(options)
	require.NoError(t, err)

	// Spend the only token so the next request has to wait for the refill.
	require.NoError(t, limiter.Wait(t.Context()))

	waited := make(chan error, 1)
	go func() { waited <- limiter.Wait(t.Context()) }()
	require.Eventually(t, func() bool { return len(limiter.admission) == 1 }, time.Second, time.Millisecond)
	limiter.Stop()

	require.ErrorIs(t, <-waited, ErrLimiterStopped)
}

// TestAdmitAfterWaitRefusesAStoppedLimiter covers the check that follows the
// wait for a budget: the timer and a release can be ready at the same moment, so
// a request whose budget came due is refused when the limiter was stopped in
// between. The wait test above cannot reach that moment, and this calls the
// decision directly so removing the check fails here.
func TestAdmitAfterWaitRefusesAStoppedLimiter(t *testing.T) {
	limiter, err := newPerHostRateLimiter(&types.Options{RateLimit: 1, RateLimitDuration: time.Millisecond})
	require.NoError(t, err)
	require.NoError(t, limiter.admitAfterWait(), "a live limiter admits the request whose budget came due")

	limiter.Stop()

	require.ErrorIs(t, limiter.admitAfterWait(), ErrLimiterStopped,
		"a request whose budget came due after the limiter was stopped has to be refused")
}

// A limiter with no budget to enforce is still refused once it is released: the
// unlimited fast path used to return before the stopped check, so a held
// reference to a released limiter admitted every request.
func TestReleasedUnlimitedLimiterDoesNotAdmit(t *testing.T) {
	options := &types.Options{RateLimit: 0, RateLimitDuration: time.Hour}
	limiter, err := newPerHostRateLimiter(options)
	require.NoError(t, err)
	require.NoError(t, limiter.Wait(t.Context()), "an unlimited limiter admits while it is live")

	limiter.Stop()

	require.ErrorIs(t, limiter.Wait(t.Context()), ErrLimiterStopped)
}

// TestStopAfterTheBudgetCameDueDoesNotAdmit covers the check that follows the
// wait for a budget. The limiter is marked stopped while the request waits on
// its timer, without the cancellation that would take the other branch, so only
// the check after the timer can refuse it.
func TestStopAfterTheBudgetCameDueDoesNotAdmit(t *testing.T) {
	limiter, err := newPerHostRateLimiter(&types.Options{RateLimit: 1, RateLimitDuration: 200 * time.Millisecond})
	require.NoError(t, err)
	// Spend the only token so the next request waits about 200ms for the refill.
	require.NoError(t, limiter.Wait(t.Context()))

	afterAdmissionHook = func() {
		afterAdmissionHook = nil
		time.AfterFunc(100*time.Millisecond, func() { limiter.stopped.Store(true) })
	}
	t.Cleanup(func() { afterAdmissionHook = nil })

	require.ErrorIs(t, limiter.Wait(t.Context()), ErrLimiterStopped)
}
