package list

import (
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

// TestSetItemCollapsesTheRootPathSpellings pins that the spellings of one origin
// are one target: the scheme and host case, the default port, and the root
// written with a slash or left out. Each of them addresses the same resource, so
// scanning more than one of them runs every template several times over for the
// same host and inflates the result count.
func TestSetItemCollapsesTheRootPathSpellings(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
	}
	t.Cleanup(input.Close)
	add := func(raw string) {
		meta := contextargs.NewMetaInput()
		meta.Input = raw
		input.setItem(meta, nil)
	}

	add("http://acme.test")
	add("http://acme.test/")
	add("http://acme.test:80")
	add("http://acme.test:80/")
	add("HTTP://ACME.test/")

	require.Equal(t, int64(4), input.dupeCount, "four of the five spellings are the same target")
	require.Equal(t, int64(1), input.inputCount)

	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input)
		return true
	})
	require.Equal(t, []string{"http://acme.test"}, got, "the target that is scanned is the canonical form")
}

// TestSetItemKeepsDistinctOriginsApart is the other half: targets a server can
// answer differently must stay separate, or the canonical form would shrink the
// attack surface.
func TestSetItemKeepsDistinctOriginsApart(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
	}
	t.Cleanup(input.Close)
	add := func(raw string) {
		meta := contextargs.NewMetaInput()
		meta.Input = raw
		input.setItem(meta, nil)
	}

	add("http://acme.test")
	add("https://acme.test")
	add("http://acme.test:8080")
	add("http://acme.test//")
	add("http://acme.test/A")
	add("http://acme.test/a")

	require.Equal(t, int64(0), input.dupeCount, "none of these may be dropped as a duplicate")
	require.Equal(t, int64(6), input.inputCount)
}
