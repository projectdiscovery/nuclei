package list

import (
	"fmt"
	"sort"
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

// TestSetItemCollapsesHostSpellings pins the provider side of the host folding:
// the same host written in its absolute form, and the same address written as an
// expanded IPv6 literal, is one target and not two.
func TestSetItemCollapsesHostSpellings(t *testing.T) {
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
	add("http://acme.test.")
	add("http://ACME.test.:80/")
	add("http://[::1]")
	add("http://[0:0:0:0:0:0:0:1]:80/")

	require.Equal(t, int64(3), input.dupeCount, "the absolute form and the expanded address are the same targets")
	require.Equal(t, int64(2), input.inputCount)

	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input)
		return true
	})
	sort.Strings(got)
	require.Equal(t, []string{"http://[::1]", "http://acme.test"}, got, "the targets that are scanned are the canonical forms")
}

// TestSetItemCollapsesACrawlerList measures the whole list rather than one pair:
// a list written the way a crawler writes one, where every host appears once
// relative and once absolute, used to scan every host twice.
func TestSetItemCollapsesACrawlerList(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
	}
	t.Cleanup(input.Close)

	const hosts = 40
	for i := 0; i < hosts; i++ {
		host := fmt.Sprintf("host%02d.example.com", i)
		for _, raw := range []string{"http://" + host, "http://" + host + ".", "http://" + host + ":80/"} {
			meta := contextargs.NewMetaInput()
			meta.Input = raw
			input.setItem(meta, nil)
		}
	}
	for i := 1; i <= 4; i++ {
		compressed := fmt.Sprintf("http://[2001:db8::%x]", i)
		expanded := fmt.Sprintf("http://[2001:0db8:0000:0000:0000:0000:0000:%04x]", i)
		for _, raw := range []string{compressed, expanded} {
			meta := contextargs.NewMetaInput()
			meta.Input = raw
			input.setItem(meta, nil)
		}
	}

	require.Equal(t, int64(hosts+4), input.inputCount, "one target per host")
	require.Equal(t, int64(2*hosts+4), input.dupeCount, "two extra spellings per hostname, one per IPv6 address")
}
