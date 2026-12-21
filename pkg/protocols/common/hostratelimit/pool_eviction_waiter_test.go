package hostratelimit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// slowPoolOptions admits one request an hour, so a second request to the same
// host is still waiting for its next token while a test runs.
func slowPoolOptions() *types.Options {
	return &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
}

// waitingRequest spends a host's only token and returns a channel carrying the
// result of a second request that is now waiting for the next one.
func waitingRequest(t *testing.T, pool *PerHostRateLimitPool, host string) (<-chan error, *PerHostRateLimiter) {
	t.Helper()

	limiter, err := pool.GetOrCreate(host)
	if err != nil {
		t.Fatalf("create limiter for %s: %s", host, err)
	}
	// An evicted limiter is no longer in the pool, so Close never stops it and a
	// waiter would sit on its hour-long timer until the binary exits.
	t.Cleanup(limiter.Stop)
	if err := limiter.Wait(context.Background()); err != nil {
		t.Fatalf("first request to %s: %s", host, err)
	}

	// The request signals when it is blocked on its budget, not when it has
	// merely arrived: the counter goes up before the admission select, so a
	// request paused there would be released by the eviction for free and the
	// test would pass without ever testing a waiter.
	blocked := make(chan struct{})
	var once sync.Once
	limiter.onBlocked = func() { once.Do(func() { close(blocked) }) }

	waiting := make(chan error, 1)
	go func() { waiting <- limiter.Wait(context.Background()) }()

	select {
	case <-blocked:
	case <-time.After(2 * time.Second):
		t.Fatalf("the second request to %s never blocked on its budget", host)
	}

	return waiting, limiter
}

func requireReleased(t *testing.T, waiting <-chan error, why string) {
	t.Helper()

	select {
	case err := <-waiting:
		if err != nil {
			t.Fatalf("%s: released with error: %s", why, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: the request is still waiting for a token it will never get", why)
	}
}

// TestCapacityEvictionKeepsTheWaitingRequestInItsBudget pins what eviction must
// not do. An evicted limiter keeps refilling at the configured rate, so a
// request queued on it waits exactly as long as it would have waited without the
// eviction. Stopping the limiter instead returns every waiter nil at once, which
// lets a host whose workers are all queued skip its budget, and LRU eviction
// picks exactly those hosts.
func TestCapacityEvictionKeepsTheWaitingRequestInItsBudget(t *testing.T) {
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, slowPoolOptions())
	t.Cleanup(pool.Close)

	waiting, limiter := waitingRequest(t, pool, "http://slow.example.com")

	if _, err := pool.GetOrCreate("http://other.example.com"); err != nil {
		t.Fatalf("second host: %s", err)
	}
	if _, ok := pool.GetLimiterForHost("http://slow.example.com"); ok {
		t.Fatal("the slow host was not evicted, so this test checks nothing")
	}

	select {
	case err := <-waiting:
		t.Fatalf("capacity eviction released the queued request early (err: %v), so it went out past the host budget", err)
	case <-time.After(250 * time.Millisecond):
		// The waiter may have returned just before the timeout fired, and Go
		// would pick either case. Look once more before calling it still waiting.
		select {
		case err := <-waiting:
			t.Fatalf("capacity eviction released the queued request early (err: %v), so it went out past the host budget", err)
		default:
		}
		// The result is published by the worker, not by Wait: a Wait that has
		// returned but whose worker has not sent yet would look like a waiter
		// that is still blocked. The counter drops before the send, so zero here
		// means the request was released after all.
		if limiter.Waiting() == 0 {
			t.Fatal("capacity eviction released the queued request early: nothing is waiting on the limiter any more, so it went out past the host budget")
		}
	}
}

// TestEvictAllReleasesEveryWaitingRequest pins what Close has to do: the pool is
// gone, so no waiter may be left holding a budget that will never admit it.
func TestEvictAllReleasesEveryWaitingRequest(t *testing.T) {
	pool := NewPerHostRateLimitPool(10, time.Hour, time.Hour, slowPoolOptions())
	t.Cleanup(pool.Close)

	first, _ := waitingRequest(t, pool, "http://one.example.com")
	second, _ := waitingRequest(t, pool, "http://two.example.com")

	pool.EvictAll()

	requireReleased(t, first, "EvictAll")
	requireReleased(t, second, "EvictAll")
}

// TestCloseReleasesTheWaiterOfAnEvictedLimiter pins what shutdown has to do. A
// capacity eviction takes the limiter out of the pool without stopping it, so
// its waiter keeps its budget while the scan runs, but nothing else will ever
// release it: Close must, or the request stays blocked until its reservation
// timer fires and is admitted after the pool is gone.
func TestCloseReleasesTheWaiterOfAnEvictedLimiter(t *testing.T) {
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, slowPoolOptions())

	waiting, _ := waitingRequest(t, pool, "http://evicted.example.com")

	if _, err := pool.GetOrCreate("http://other.example.com"); err != nil {
		t.Fatalf("second host: %s", err)
	}
	if _, ok := pool.GetLimiterForHost("http://evicted.example.com"); ok {
		t.Fatal("the first host was not evicted, so this test checks nothing")
	}

	pool.Close()

	requireReleased(t, waiting, "Close")
}

// TestGetOrCreateDuringCloseDoesNotLeaveAWaiterHanging covers the race the
// drain cannot win on its own: a GetOrCreate that was waiting on the pool's lock
// while Close ran would otherwise create a limiter after the drain, and a
// request that queued on it would sit on its budget until its own timer fired.
// A closed pool refuses to create one.
func TestGetOrCreateDuringCloseDoesNotLeaveAWaiterHanging(t *testing.T) {
	for i := 0; i < 20; i++ {
		pool := NewPerHostRateLimitPool(4, time.Hour, time.Hour, slowPoolOptions())

		created := make(chan *PerHostRateLimiter, 1)
		failed := make(chan error, 1)
		go func() {
			limiter, err := pool.GetOrCreate("http://late.example.com")
			if err != nil {
				failed <- err
				return
			}
			created <- limiter
		}()

		pool.Close()

		select {
		case limiter := <-created:
			// Created before the drain: the pool stopped it, so nothing can queue
			// on it for a budget that will never admit.
			t.Cleanup(limiter.Stop)
			select {
			case <-limiter.ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("a limiter created around Close is still admitting requests")
			}
		case err := <-failed:
			if !errors.Is(err, ErrPoolClosed) {
				t.Fatalf("unexpected error from a create racing Close: %s", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("GetOrCreate did not return around Close")
		}
	}
}

// TestGetOrCreateAfterCloseIsRefused is the contract the race above rests on: a
// pool that has been closed creates no limiters, so nothing can queue on one
// after the drain.
func TestGetOrCreateAfterCloseIsRefused(t *testing.T) {
	pool := NewPerHostRateLimitPool(4, time.Hour, time.Hour, slowPoolOptions())
	pool.Close()

	limiter, err := pool.GetOrCreate("http://after.example.com")
	requireNilLimiter(t, limiter)
	if !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("a closed pool must refuse to create a limiter, got %v", err)
	}
}

func requireNilLimiter(t *testing.T, limiter *PerHostRateLimiter) {
	t.Helper()
	if limiter != nil {
		t.Fatalf("a refused create returned a limiter: %+v", limiter)
	}
}

// TestEvictedLimiterWithNothingWaitingIsNotHeld is the memory contract: the pool
// drops limiters by capacity and TTL, and one nothing waits on has nothing left
// to release, so holding it until Close would keep a limiter, its rate.Limiter
// and its channels alive for every host a large scan saw.
func TestEvictedLimiterWithNothingWaitingIsNotHeld(t *testing.T) {
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, &types.Options{RateLimit: 10, RateLimitDuration: time.Second})
	t.Cleanup(pool.Close)

	if _, err := pool.GetOrCreate("http://idle.example.com"); err != nil {
		t.Fatalf("first host: %s", err)
	}
	// the second host evicts the first by capacity, and nothing waits on it
	if _, err := pool.GetOrCreate("http://next.example.com"); err != nil {
		t.Fatalf("second host: %s", err)
	}
	if _, ok := pool.GetLimiterForHost("http://idle.example.com"); ok {
		t.Fatal("the first host was not evicted, so this test checks nothing")
	}

	if held := pool.evicted.len(); held != 0 {
		t.Fatalf("an evicted limiter nothing waits on is still held (%d held), so memory grows with the hosts a scan sees", held)
	}
}

// TestEvictedLimiterIsForgottenWhenItsWaiterLeaves pins the other half: the
// limiter is held while a request waits on it, so Close can release it, and it
// is let go as soon as that request stops waiting.
func TestEvictedLimiterIsForgottenWhenItsWaiterLeaves(t *testing.T) {
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, slowPoolOptions())
	t.Cleanup(pool.Close)

	limiter, err := pool.GetOrCreate("http://leaving.example.com")
	if err != nil {
		t.Fatalf("first host: %s", err)
	}
	t.Cleanup(limiter.Stop)
	if err := limiter.Wait(context.Background()); err != nil {
		t.Fatalf("first request: %s", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	blocked := make(chan struct{})
	var once sync.Once
	limiter.onBlocked = func() { once.Do(func() { close(blocked) }) }
	waiting := make(chan error, 1)
	go func() { waiting <- limiter.Wait(ctx) }()

	select {
	case <-blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("the second request never blocked on its budget")
	}

	if _, err := pool.GetOrCreate("http://other.example.com"); err != nil {
		t.Fatalf("second host: %s", err)
	}
	if held := pool.evicted.len(); held != 1 {
		t.Fatalf("an evicted limiter with a waiter must be held for Close, held %d", held)
	}

	cancel()
	if err := <-waiting; !errors.Is(err, context.Canceled) {
		t.Fatalf("the waiter did not stop on its context: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for pool.evicted.len() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the evicted limiter is still held after its last waiter left")
		}
		time.Sleep(time.Millisecond)
	}
}
