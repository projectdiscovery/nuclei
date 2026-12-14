package list

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// newExcludeBenchProvider builds a provider holding targets inputs and returns
// the exclusion values naming one host in every stride of them.
func newExcludeBenchProvider(b *testing.B, targets, exclusions, stride int) (*ListInputProvider, []string) {
	b.Helper()

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		b.Fatal(err)
	}
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
		excludedHosts: make(map[string]struct{}),
	}
	b.Cleanup(input.Close)
	for i := 0; i < targets; i++ {
		meta := contextargs.NewMetaInput()
		meta.Input = fmt.Sprintf("https://host-%d.example.com/path", i)
		input.setItem(meta, nil)
	}

	excludes := make([]string, 0, exclusions)
	for i := 0; i < exclusions; i++ {
		excludes = append(excludes, fmt.Sprintf("host-%d.example.com", i*stride))
	}
	return input, excludes
}

// BenchmarkApplyExclusions measures applying an -exclude-targets list to a
// loaded input list, the work the runner does once before a scan.
//
// per-value applies one exclusion at a time, which walks the whole input once
// per exclusion and is what the runner did before. single-pass applies the
// list in one walk, which is what it does now.
func BenchmarkApplyExclusions(b *testing.B) {
	cases := []struct {
		targets    int
		exclusions int
		// perValue is skipped where one value at a time walks so many inputs
		// that a single run takes minutes.
		perValue bool
	}{
		{targets: 10000, exclusions: 200, perValue: true},
		{targets: 100000, exclusions: 200, perValue: true},
		{targets: 100000, exclusions: 2000},
	}
	for _, size := range cases {
		b.Run(fmt.Sprintf("single-pass/targets=%d/exclusions=%d", size.targets, size.exclusions), func(b *testing.B) {
			input, excludes := newExcludeBenchProvider(b, size.targets, size.exclusions, 7)
			// Applying the exclusions removes the matching entries, so every
			// iteration needs the input it started with or it measures a
			// smaller list than the case describes.
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				input, excludes = newExcludeBenchProvider(b, size.targets, size.exclusions, 7)
				b.StartTimer()
				input.excludeTargets(excludes)
			}
		})
		if !size.perValue {
			continue
		}
		b.Run(fmt.Sprintf("per-value/targets=%d/exclusions=%d", size.targets, size.exclusions), func(b *testing.B) {
			input, excludes := newExcludeBenchProvider(b, size.targets, size.exclusions, 7)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				input, excludes = newExcludeBenchProvider(b, size.targets, size.exclusions, 7)
				b.StartTimer()
				for _, exclude := range excludes {
					input.Del("", exclude)
				}
			}
		})
	}
}

// BenchmarkIterate measures one pass over the loaded input, which the engine
// runs once per template.
func BenchmarkIterate(b *testing.B) {
	for _, withExclusions := range []bool{false, true} {
		name := "no-exclusions"
		if withExclusions {
			name = "after-exclusions"
		}
		b.Run(name, func(b *testing.B) {
			input, excludes := newExcludeBenchProvider(b, 20000, 200, 7)
			if withExclusions {
				input.excludeTargets(excludes)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				input.Iterate(func(*contextargs.MetaInput) bool { return true })
			}
		})
	}
}
