package http

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// A sequence of two requests over a payload iterator whose total is clamped at
// MaxInt multiplies to a number an int cannot hold. The product wrapped into a
// negative total, and the dependent-payload accounting read that as a plan it
// had already exceeded: it reported "dependent payload request accounting
// exceeded planned requests" before it checked whether anything had been found.
func TestRequestGeneratorTotalSaturatesOverASequence(t *testing.T) {
	values := make([]string, 60_000)
	generator, err := generators.New(map[string]interface{}{"a": values, "b": values, "c": values, "d": values}, generators.ClusterBombAttack, "", nil, "", &types.Options{})
	require.NoError(t, err)

	iterator := generator.NewIterator()
	require.Equal(t, math.MaxInt, iterator.Total(), "the iterator total is clamped")

	requestGenerator := &requestGenerator{
		request:         &Request{Path: []string{"{{BaseURL}}/first", "{{BaseURL}}/second"}},
		payloadIterator: iterator,
	}

	require.Equal(t, math.MaxInt, requestGenerator.Total(),
		"two requests over a clamped payload total saturate instead of wrapping")
	require.Equal(t, math.MaxInt, requestGenerator.Remaining(),
		"the remaining count saturates too")
}

// TestUnsentAfterStopSaturates covers the cleanup count: the generator's
// remaining count is clamped at MaxInt, so adding this request wrapped negative
// and the cleanup skipped its progress update for every abandoned request.
func TestUnsentAfterStopSaturates(t *testing.T) {
	require.Equal(t, 5, unsentAfterStop(4, false))
	require.Equal(t, 4, unsentAfterStop(4, true), "a processed request is not counted again")
	require.Equal(t, math.MaxInt, unsentAfterStop(math.MaxInt, false), "the count saturates")
	require.Equal(t, math.MaxInt, unsentAfterStop(math.MaxInt, true))

	remaining := math.MaxInt
	require.Negative(t, remaining+1, "the wrap this replaces")
}
