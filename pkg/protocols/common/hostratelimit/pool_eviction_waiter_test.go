package hostratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// slowPoolOptions admits one request an hour, so a second request to the same
// host is still waiting when the host leaves the pool.
func slowPoolOptions() *types.Options {
	return &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
}

// busyLimiter returns a limiter with its burst spent and one request waiting for
// the next token. The returned channel carries that request's result.
func busyLimiter(t *testing.T, pool *PerHostRateLimitPool, host string) <-chan error {
	t.Helper()

	limiter, err := pool.GetOrCreate(host)
	if err != nil {
		t.Fatalf("create limiter for %s: %s", host, err)
	}
	if err := limiter.Wait(context.Background()); err != nil {
		t.Fatalf("first request to %s: %s", host, err)
	}

	waiting := make(chan error, 1)
	go func() { waiting <- limiter.Wait(context.Background()) }()

	// give the waiting request time to reach the limiter
	time.Sleep(50 * time.Millisecond)

	return waiting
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

// A pool of one entry evicts the host of a request that is waiting for its next
// token. The request must not keep waiting for a budget the pool has forgotten:
// it would sit out the whole -rl window and then fail as a host timeout.
func TestCapacityEvictionReleasesTheWaitingRequest(t *testing.T) {
	pool := NewPerHostRateLimitPool(1, time.Hour, time.Hour, slowPoolOptions())
	t.Cleanup(pool.Close)

	waiting := busyLimiter(t, pool, "http://slow.example.com")

	if _, err := pool.GetOrCreate("http://other.example.com"); err != nil {
		t.Fatalf("second host: %s", err)
	}

	requireReleased(t, waiting, "capacity eviction")
}

func TestEvictHostReleasesTheWaitingRequest(t *testing.T) {
	pool := NewPerHostRateLimitPool(10, time.Hour, time.Hour, slowPoolOptions())
	t.Cleanup(pool.Close)

	waiting := busyLimiter(t, pool, "http://slow.example.com")
	if !pool.EvictHost("http://slow.example.com") {
		t.Fatal("EvictHost did not find the host")
	}

	requireReleased(t, waiting, "EvictHost")
}

func TestResizeReleasesTheWaitingRequest(t *testing.T) {
	pool := NewPerHostRateLimitPool(10, time.Hour, time.Hour, slowPoolOptions())
	t.Cleanup(pool.Close)

	waiting := busyLimiter(t, pool, "http://slow.example.com")
	// the second host makes the first the oldest entry, which a resize to one
	// entry evicts
	if _, err := pool.GetOrCreate("http://other.example.com"); err != nil {
		t.Fatalf("second host: %s", err)
	}
	if evicted := pool.Resize(1); evicted != 1 {
		t.Fatalf("Resize evicted %d entries, want 1", evicted)
	}

	requireReleased(t, waiting, "Resize")
}

// EvictAll stops every limiter in the pool, so a waiter of any host is released.
func TestEvictAllReleasesEveryWaitingRequest(t *testing.T) {
	pool := NewPerHostRateLimitPool(10, time.Hour, time.Hour, slowPoolOptions())
	t.Cleanup(pool.Close)

	first := busyLimiter(t, pool, "http://one.example.com")
	second := busyLimiter(t, pool, "http://two.example.com")

	pool.EvictAll()

	requireReleased(t, first, "EvictAll")
	requireReleased(t, second, "EvictAll")
}
