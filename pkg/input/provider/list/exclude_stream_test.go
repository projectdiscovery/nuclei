package list

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/hmap/filekv"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// Stream mode iterates the file it wrote, which cannot drop an excluded entry
// once it is in there, so the per-entry exclusion check has to stay for it.
func TestIterateSkipsExcludedInputsInStreamMode(t *testing.T) {
	fkvOptions := filekv.DefaultOptions
	fkvOptions.Path = t.TempDir() + "/stream.kv"
	stream, err := filekv.Open(fkvOptions)
	require.NoError(t, err)

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)

	input := &ListInputProvider{
		hostMap:       hm,
		hostMapStream: stream,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
		excludedHosts: make(map[string]struct{}),
	}
	t.Cleanup(input.Close)

	keep := contextargs.NewMetaInput()
	keep.Input = "https://keep.example.com/"
	drop := contextargs.NewMetaInput()
	drop.Input = "https://drop.example.com/"
	for _, meta := range []*contextargs.MetaInput{keep, drop} {
		input.setItem(meta, nil)
	}

	// -eh records the excluded entry under its stored key
	input.Del("", "drop.example.com")
	require.NotEmpty(t, input.excludedHosts)

	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input)
		return true
	})
	require.Equal(t, []string{"https://keep.example.com/"}, got)
}
