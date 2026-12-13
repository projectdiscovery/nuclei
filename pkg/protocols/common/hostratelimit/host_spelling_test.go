package hostratelimit

import (
	"testing"

	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestPerHostRateLimitPoolTreatsTrailingDotAsOneHost is the consequence the key
// exists for: a target list holding both spellings of a host must draw on one
// per-host budget. Two buckets means twice the request rate at a host that
// asked for one.
func TestPerHostRateLimitPoolTreatsTrailingDotAsOneHost(t *testing.T) {
	opts := &types.Options{RateLimit: 2, RateLimitDuration: time.Second}
	pool := NewPerHostRateLimitPool(16, time.Hour, time.Hour, opts)
	t.Cleanup(pool.Close)

	plain, err := pool.GetOrCreate("http://budget.example.com/")
	require.NoError(t, err)
	dotted, err := pool.GetOrCreate("http://budget.example.com./")
	require.NoError(t, err)

	require.Equal(t, 1, pool.Size(), "both spellings of one host must share one limiter")
	require.Same(t, plain, dotted, "both spellings must return the same limiter")
}
