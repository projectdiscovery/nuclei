package protocolstate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The set answers exactly what the linear scan answered, including the root
// dot and the case folding.
func TestExcludedTargetsMatchTheLinearScan(t *testing.T) {
	entries := []string{
		"Example.com",
		"example.com.",
		"8.8.8.8",
		"[2001:db8::1]",
		" sub.example.com ",
		"",
	}
	set := buildExcludedTargets(entries)

	hosts := []string{
		"example.com",
		"EXAMPLE.COM",
		"example.com.",
		"Example.Com.",
		"8.8.8.8",
		"2001:db8::1",
		"[2001:db8::1]",
		"sub.example.com",
		"sub.example.com.",
		"keep.example.com",
		"notexample.com",
		"8.8.8.80",
		"",
	}
	for _, host := range hosts {
		require.Equal(t, linearExcluded(entries, host), isExcludedTarget(set, host), "host %q", host)
	}
}

// linearExcluded is the scan isExcludedTarget used to do, kept here so the set
// is checked against the behaviour it replaces.
func linearExcluded(excludedTargets []string, vals ...string) bool {
	for _, excluded := range excludedTargets {
		if ex := CanonicalizeHost(strings.TrimSpace(excluded)); ex != "" {
			exTrimmed := strings.TrimSuffix(ex, ".")
			for _, v := range vals {
				if strings.EqualFold(v, ex) || (exTrimmed != "" && strings.EqualFold(strings.TrimSuffix(v, "."), exTrimmed)) {
					return true
				}
			}
		}
	}
	return false
}

func excludedBenchmarkEntries(n int) []string {
	entries := make([]string, 0, n)
	for i := 0; i < n; i++ {
		entries = append(entries, fmt.Sprintf("excluded%d.example.com", i))
	}
	return entries
}

// BenchmarkExcludedTargetLinear is the cost before: every host check
// canonicalized the whole list.
func BenchmarkExcludedTargetLinear(b *testing.B) {
	entries := excludedBenchmarkEntries(200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		linearExcluded(entries, "target.example.com")
	}
}

// BenchmarkExcludedTargetSet is the cost now: one lookup per value.
func BenchmarkExcludedTargetSet(b *testing.B) {
	set := buildExcludedTargets(excludedBenchmarkEntries(200))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		isExcludedTarget(set, "target.example.com")
	}
}

// Dialers is exported, so a caller can build one by hand without the set. The
// check builds it from the list in that case.
func TestExcludedTargetsForAHandBuiltDialers(t *testing.T) {
	hand := &Dialers{ExcludeTargets: []string{"192.0.2.12", "Example.COM"}}
	set := hand.excludedTargetsLocked()
	require.True(t, isExcludedTarget(set, "192.0.2.12"))
	require.True(t, isExcludedTarget(set, "example.com"))
	require.False(t, isExcludedTarget(set, "192.0.2.13"))

	empty := &Dialers{}
	require.Nil(t, empty.excludedTargetsLocked())
	require.False(t, isExcludedTarget(empty.excludedTargetsLocked(), "192.0.2.12"))
}
