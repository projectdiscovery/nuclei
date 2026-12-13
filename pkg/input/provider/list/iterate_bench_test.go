package list

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// BenchmarkIterate measures one pass over the loaded input. The engine makes one
// pass per template, so the cost of decoding a stored input is paid once per
// target per template.
func BenchmarkIterate(b *testing.B) {
	for _, targets := range []int{1000, 20000} {
		b.Run(fmt.Sprintf("targets=%d", targets), func(b *testing.B) {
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
				meta.Input = fmt.Sprintf("https://host-%d.example.com/path?q=%d", i, i)
				input.setItem(meta, nil)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				input.Iterate(func(*contextargs.MetaInput) bool { return true })
			}
		})
	}
}
