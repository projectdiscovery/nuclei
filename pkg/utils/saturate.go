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

// SaturatingAddInt64 is SaturatingAddInt for the scan-wide totals, which are
// counted in int64.
func SaturatingAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// SaturatingMulInt64 is SaturatingMulInt for the scan-wide totals, which are
// counted in int64.
func SaturatingMulInt64(a, b int64) int64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}
