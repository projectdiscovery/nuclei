package hostratelimit

import (
	"fmt"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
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
