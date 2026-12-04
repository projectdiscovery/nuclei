package types

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// The queue scheduler applies the rate limit to each host itself, so it
// never uses the global limiter; the other strategies always do.
func TestUsesGlobalRateLimit(t *testing.T) {
	for strategy, want := range map[string]bool{
		"queue": false, "QUEUE": false, "template-spray": true, "host-spray": true, "auto": true, "": true,
	} {
		options := DefaultOptions()
		options.ScanStrategy = strategy
		assert.Equal(t, want, options.UsesGlobalRateLimit(), "strategy %q", strategy)
	}
}

// Under the queue scheduler -rl is per host, 50 a second unless set.
func TestQueueHostRateLimit(t *testing.T) {
	tests := []struct {
		name     string
		set      bool
		limit    int
		duration time.Duration
		want     float64
	}{
		{name: "-rl not set", limit: 150, duration: time.Second, want: DefaultQueueHostRateLimit},
		{name: "-rl 20", set: true, limit: 20, duration: time.Second, want: 20},
		{name: "-rl 0", set: true, limit: 0, duration: time.Second, want: 0},
		{name: "-rl 120 -rld 1m", set: true, limit: 120, duration: time.Minute, want: 2},
		{name: "no duration", set: true, limit: 30, want: 30},
	}
	for _, test := range tests {
		options := DefaultOptions()
		options.ScanStrategy = "queue"
		options.RateLimitSet, options.RateLimit, options.RateLimitDuration = test.set, test.limit, test.duration
		assert.InDelta(t, test.want, options.QueueHostRateLimit(), 1e-9, test.name)
	}
	options := DefaultOptions()
	options.RateLimitSet = true
	assert.True(t, options.Copy().RateLimitSet, "Copy keeps RateLimitSet")
}

// A rate an SDK caller sets directly on Options counts as chosen, as one set
// through the command line or WithGlobalRateLimit does.
func TestQueueHostRateLimitFromOptions(t *testing.T) {
	options := DefaultOptions()
	options.ScanStrategy = "queue"
	options.RateLimit = 20
	assert.InDelta(t, 20.0, options.QueueHostRateLimit(), 1e-9)

	options = DefaultOptions()
	options.ScanStrategy = "queue"
	options.RateLimitSet = true // -rl 150 given explicitly
	assert.InDelta(t, float64(DefaultRateLimit), options.QueueHostRateLimit(), 1e-9)
}
