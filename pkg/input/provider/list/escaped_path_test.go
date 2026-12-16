package list

import (
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

// An escape in the path is part of the target: an encoded slash is data inside
// a segment, while a plain slash ends it. The provider dedupes on the collapsed
// URL, so folding the two together would drop one of two targets a server
// answers differently.
func TestSetItemKeepsEscapedPathsApart(t *testing.T) {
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
	add("https://acme.test/a/b")
	add("https://acme.test/a%2Fb")
	add("https://acme.test/x?y")
	add("https://acme.test/x%3Fy")

	require.Equal(t, int64(0), input.dupeCount, "no target may be dropped as a duplicate")
	require.Equal(t, int64(4), input.inputCount)
	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input)
		return true
	})
	require.ElementsMatch(t, []string{
		"https://acme.test/a/b",
		"https://acme.test/a%2Fb",
		"https://acme.test/x?y",
		"https://acme.test/x%3Fy",
	}, got)
}

// Equivalent spellings of the same path still collapse onto one target.
func TestSetItemCollapsesEquivalentEscapes(t *testing.T) {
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
	add("https://acme.test/a%2Fb")
	add("https://acme.test/a%2fb")
	add("https://acme.test/~user")
	add("https://acme.test/%7Euser")
	add("https://acme.test/xAy")
	add("https://acme.test/x%41y")

	require.Equal(t, int64(3), input.dupeCount)
	require.Equal(t, int64(3), input.inputCount)
}
