package fuzz

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestIsNumericParameterMatchesAtoi checks the allocation-free numeric check
// against strconv.Atoi, which it replaces in execWithInput: a parameter can be
// a whole request body, and Atoi copies such a string to report that it is not
// a number.
func TestIsNumericParameterMatchesAtoi(t *testing.T) {
	cases := []string{
		"", "0", "1", "42", "-1", "+7", "007", "000000000000000000001",
		"9223372036854775807", "9223372036854775808", "-9223372036854775808",
		"1.5", "1e3", " 1", "1 ", "0x10", "abc", "1a", "-", "+", "000",
		strings.Repeat("0", 4096) + "5", strings.Repeat("9", 4096),
		strings.Repeat("a", 4096), "a=1&b=2",
	}
	for _, c := range cases {
		_, err := strconv.Atoi(c)
		want := err == nil
		require.Equal(t, want, isNumericParameter(c), "isNumericParameter(%q) must agree with strconv.Atoi", shortForm(c))
	}
}

// TestNumericParameterDetectionDoesNotCopy guards the reason for the check: a
// long parameter must not be copied to decide that it is not a number.
func TestNumericParameterDetectionDoesNotCopy(t *testing.T) {
	body := strings.Repeat("a", 1<<20)
	result := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if isNumericParameter(body) {
				b.Fatal("a body of letters is not a number")
			}
		}
	})
	t.Logf("%d B/op for a %d byte parameter", result.AllocedBytesPerOp(), len(body))
	if result.AllocedBytesPerOp() > 0 {
		t.Fatalf("deciding that a parameter is not a number allocated %d bytes", result.AllocedBytesPerOp())
	}
}

func shortForm(s string) string {
	if len(s) > 32 {
		return s[:16] + "..." + s[len(s)-8:]
	}
	return s
}
