package utils

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSaturatingCountsClampAtMaxInt(t *testing.T) {
	require.Equal(t, 3, SaturatingAddInt(1, 2))
	require.Equal(t, math.MaxInt, SaturatingAddInt(math.MaxInt, 1), "a sum past the largest int clamps")
	require.Equal(t, math.MaxInt, SaturatingAddInt(math.MaxInt, math.MaxInt))

	require.Equal(t, 6, SaturatingMulInt(2, 3))
	require.Equal(t, 0, SaturatingMulInt(0, math.MaxInt))
	require.Equal(t, math.MaxInt, SaturatingMulInt(math.MaxInt, 2), "a product past the largest int clamps")
	require.Equal(t, math.MaxInt, SaturatingMulInt(math.MaxInt, math.MaxInt))

	// the wrap these helpers replace, stated so the reason is in the test
	remaining := math.MaxInt
	require.Negative(t, remaining+1, "an int count that passes MaxInt wraps negative")
}
