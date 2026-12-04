package types

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The queue scheduler paces each host on its own, so it uses the global rate
// limit only when the user set one; the other strategies always use it.
func TestUsesGlobalRateLimit(t *testing.T) {
	tests := []struct {
		strategy string
		set      bool
		want     bool
	}{
		{"queue", false, false},
		{"queue", true, true},
		{"QUEUE", false, false},
		{"template-spray", false, true},
		{"host-spray", false, true},
		{"auto", false, true},
		{"", false, true},
	}
	for _, test := range tests {
		options := DefaultOptions()
		options.ScanStrategy = test.strategy
		options.RateLimitSet = test.set
		assert.Equal(t, test.want, options.UsesGlobalRateLimit(), "strategy %q, rate limit set %v", test.strategy, test.set)
	}
	assert.True(t, DefaultOptions().Copy().UsesGlobalRateLimit())
	options := DefaultOptions()
	options.ScanStrategy, options.RateLimitSet = "queue", true
	assert.True(t, options.Copy().RateLimitSet, "Copy keeps RateLimitSet")
}
