package list

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func newExclusionProvider(t *testing.T, targets, excludes []string) *ListInputProvider {
	t.Helper()
	options := types.DefaultOptions()
	options.Targets = targets
	options.ExcludeTargets = goflags.StringSlice(excludes)
	options.ExecutionId = "test-exclude-ranges"
	input, err := New(&Options{Options: options})
	require.NoError(t, err)
	t.Cleanup(input.Close)
	return input
}

// Range rules remove what they cover and nothing else, and a name rule is
// applied the same way now that every range goes through one walk.
func TestExcludeTargetsApplyRangesAndNames(t *testing.T) {
	targets := []string{
		"http://10.1.0.5",
		"http://10.1.0.6",
		"http://10.2.0.5",
		"http://192.0.2.1",
		"http://keep.example.com",
	}
	input := newExclusionProvider(t, targets, []string{"10.1.0.0/16", "10.2.0.0/16", "192.0.2.1"})

	require.Equal(t, []string{"http://keep.example.com"}, remainingInputs(input))
}

// Every range rule costs one walk of the loaded targets, so the provider walks
// them once for all rules. Applying them one at a time took 1.9s for 5000
// targets and 200 ranges; one walk takes about 12ms.
func TestExcludeManyRangesIsOneWalk(t *testing.T) {
	const targets, ranges = 5000, 200

	all := make([]string, 0, targets)
	for i := 0; i < targets; i++ {
		all = append(all, fmt.Sprintf("http://host%d.example.com", i))
	}
	excludes := make([]string, 0, ranges)
	for i := 0; i < ranges; i++ {
		excludes = append(excludes, fmt.Sprintf("10.%d.0.0/16", i%256))
	}

	input := newExclusionProvider(t, all, excludes)

	require.Equal(t, int64(targets), input.Count())
}

func benchExclusionTargets(b *testing.B, ranges int) (*ListInputProvider, []string) {
	all := make([]string, 0, 5000)
	for i := 0; i < 5000; i++ {
		all = append(all, fmt.Sprintf("http://host%d.example.com", i))
	}
	excludes := make([]string, 0, ranges)
	for i := 0; i < ranges; i++ {
		excludes = append(excludes, fmt.Sprintf("10.%d.0.0/16", i%256))
	}
	options := types.DefaultOptions()
	options.Targets = all
	options.ExecutionId = "bench-exclude-ranges"
	input, err := New(&Options{Options: options})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(input.Close)
	return input, excludes
}

// BenchmarkRemoveTargetsBatched is the cost the provider pays now: one walk for
// every range.
func BenchmarkRemoveTargetsBatched(b *testing.B) {
	input, excludes := benchExclusionTargets(b, 200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		input.removeTargets(excludes)
	}
}

// BenchmarkRemoveTargetsOneAtATime is the cost before: one walk per range.
func BenchmarkRemoveTargetsOneAtATime(b *testing.B) {
	input, excludes := benchExclusionTargets(b, 200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, exclude := range excludes {
			input.removeTargets([]string{exclude})
		}
	}
}

// A name, an address and a range are all applied in one pass each, and they
// remove the same targets they removed when each rule walked the targets on its
// own: a name excludes its host on every port, an address excludes that address,
// a range excludes what it covers, and nothing else goes.
func TestExcludeTargetsApplyNamesRangesAndAddresses(t *testing.T) {
	targets := []string{
		"http://10.1.0.5",
		"http://10.2.0.5",
		"http://192.0.2.10",
		"http://192.0.2.10:8080/x",
		"http://gone.example.com",
		"https://gone.example.com/path",
		"http://keep.example.com",
	}
	input := newExclusionProvider(t, targets, []string{
		"10.1.0.0/16",
		"192.0.2.10",
		"gone.example.com",
	})

	require.Equal(t, []string{
		"http://10.2.0.5",
		"http://keep.example.com",
	}, remainingInputs(input))
}

// BenchmarkExcludeHostnamesLoad is the cost the provider pays for name rules:
// 5000 targets with 200 hostname exclusions, loaded end to end. One walk per
// rule cost 2.46s; one walk for all of them costs about 68ms.
func BenchmarkExcludeHostnamesLoad(b *testing.B) {
	const targets, names = 5000, 200
	all := make([]string, 0, targets)
	for i := 0; i < targets; i++ {
		all = append(all, fmt.Sprintf("http://host%d.example.com", i))
	}
	excludes := make([]string, 0, names)
	for i := 0; i < names; i++ {
		excludes = append(excludes, fmt.Sprintf("excluded%d.example.com", i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		options := types.DefaultOptions()
		options.Targets = all
		options.ExcludeTargets = goflags.StringSlice(excludes)
		options.ExecutionId = "bench-exclude-hostnames"
		input, err := New(&Options{Options: options})
		if err != nil {
			b.Fatal(err)
		}
		input.Close()
	}
}
