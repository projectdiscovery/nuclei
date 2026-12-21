package utils

import "math"

// SaturatingAddInt adds two non-negative request counts, clamping at math.MaxInt
// instead of wrapping. A wrapped count is negative, and a negative total reads
// as a plan already exceeded or as no work left to do.
func SaturatingAddInt(a, b int) int {
	if b > 0 && a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
}

// SaturatingMulInt multiplies two non-negative request counts, clamping at
// math.MaxInt instead of wrapping.
func SaturatingMulInt(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxInt/b {
		return math.MaxInt
	}
	return a * b
}
