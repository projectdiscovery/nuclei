package main

import (
	"testing"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A rate limit duration is a rate limit choice, so -rld or its long form also
// has to mark the limit as set.
func TestRateLimitWasSet(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want bool
	}{
		{name: "not set", args: nil, want: false},
		{name: "-rld", args: []string{"-rld", "2s"}, want: true},
		{name: "-rate-limit-duration", args: []string{"-rate-limit-duration", "2s"}, want: true},
		{name: "-rl", args: []string{"-rl", "20"}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			flagSet := goflags.NewFlagSet()
			var limit, minute int
			var duration time.Duration
			flagSet.IntVarP(&limit, "rate-limit", "rl", 150, "")
			flagSet.DurationVarP(&duration, "rate-limit-duration", "rld", time.Second, "")
			flagSet.IntVarP(&minute, "rate-limit-minute", "rlm", 0, "")
			require.NoError(t, flagSet.CommandLine.Parse(test.args))
			assert.Equal(t, test.want, rateLimitWasSet(flagSet))
		})
	}
}
