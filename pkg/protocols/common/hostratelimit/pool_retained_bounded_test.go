package hostratelimit

import (
	"fmt"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// The retained limiters are bounded too: a scan that visits many hosts must not
// keep a limiter for every host it has ever seen.
func TestRetainedBudgetsStayBounded(t *testing.T) {
	const poolSize = 2
	options := &types.Options{RateLimit: 1, RateLimitDuration: time.Hour}
	pool := NewPerHostRateLimitPool(poolSize, time.Hour, time.Hour, options)
	t.Cleanup(pool.Close)

	var firstHostLimiter *PerHostRateLimiter
	for i := 0; i < 50; i++ {
		limiter, err := pool.GetOrCreate(fmt.Sprintf("host-%d.example:80", i))
		require.NoError(t, err)
		if i == 0 {
			// Spend the first host's budget, so a stale limiter cannot pass the
			// fresh-budget assertion below by still holding its token.
			firstHostLimiter = limiter
			limiter.Take()
		}
		require.LessOrEqual(t, pool.retained.len(), poolSize, "retained limiters stay bounded")
		require.LessOrEqual(t, pool.Size(), poolSize, "live limiters stay bounded")
	}

	// A host that fell out of both generations is remembered no more, so it
	// starts with a full budget again rather than growing the pool.
	first, err := pool.GetOrCreate("host-0.example:80")
	require.NoError(t, err)
	require.NotSame(t, firstHostLimiter, first, "a host outside both generations starts over")
	require.Equal(t, 1.0, first.limiter.Tokens())
}
