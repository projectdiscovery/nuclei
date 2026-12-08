package list

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

func newExcludeTestProvider(t *testing.T, targets ...string) *ListInputProvider {
	t.Helper()
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	input := &ListInputProvider{
		hostMap:       hm,
		normalizeURLs: true,
		patterns:      normalize.NewFingerprinter(0),
		excludedHosts: make(map[string]struct{}),
	}
	t.Cleanup(input.Close)
	for _, raw := range targets {
		meta := contextargs.NewMetaInput()
		meta.Input = raw
		input.setItem(meta, nil)
	}
	return input
}

func remainingInputs(input *ListInputProvider) []string {
	var got []string
	input.Iterate(func(value *contextargs.MetaInput) bool {
		got = append(got, value.Input)
		return true
	})
	sort.Strings(got)
	return got
}

// -eh names a host, not a pattern: excluding one address or hostname must not
// also remove addresses or hostnames that merely contain it. Entries with
// regex syntax keep regex semantics.
func TestExcludeHostRemovesOnlyThatHost(t *testing.T) {
	cases := []struct {
		name    string
		exclude string
		targets []string
		want    []string
	}{
		{"ip is not a prefix pattern", "192.0.2.1",
			[]string{"192.0.2.1", "192.0.2.10", "192.0.2.100", "192.0.2.2"},
			[]string{"192.0.2.10", "192.0.2.100", "192.0.2.2"}},
		{"dot is not a wildcard", "example.com",
			[]string{"example.com", "exampleXcom", "myexample.com", "example.com.evil.org"},
			[]string{"example.com.evil.org", "exampleXcom", "myexample.com"}},
		{"url form", "http://example.com",
			[]string{"http://example.com/", "http://example.community/"},
			[]string{"http://example.community/"}},
		{"subdomains stay excluded", "example.com",
			[]string{"example.com", "api.example.com", "deep.api.example.com", "myexample.com"},
			[]string{"myexample.com"}},
		{"regex entries still match", `\.internal$`,
			[]string{"db.internal", "cache.internal", "db.external"},
			[]string{"db.external"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			input := newExcludeTestProvider(t, c.targets...)
			input.Del("", c.exclude)
			require.Equal(t, c.want, remainingInputs(input))
		})
	}
}
