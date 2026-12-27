package list

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestExcludeTargetsSinglePassSemantics(t *testing.T) {
	opts := types.DefaultOptions()
	opts.Targets = []string{
		"https://sub.example.com",
		"https://other.example.org:8443",
		"https://other.example.org:9443",
		"https://[2001:db8::1]:443",
		"http://10.0.0.5",
		"https://regex-match-123.internal",
		"https://keep.safe.test",
	}
	opts.ExcludeTargets = []string{
		"example.com",
		"other.example.org:8443",
		"2001:db8::01",
		"10.0.0.0/24",
		`^regex-match-\d+\.internal$`,
	}

	provider, err := New(&Options{Options: opts})
	require.NoError(t, err)
	t.Cleanup(provider.Close)

	var remaining []string
	provider.Iterate(func(val *contextargs.MetaInput) bool {
		remaining = append(remaining, val.Input)
		return true
	})

	require.ElementsMatch(t, []string{
		"https://other.example.org:9443",
		"https://keep.safe.test",
	}, remaining)
}

func TestExcludeTargetsLargeInputAndExclusionList(t *testing.T) {
	const count = 2000
	targets := make([]string, 0, count)
	excludes := make([]string, 0, count/2)
	for i := range count {
		host := fmt.Sprintf("https://host-%d.example.net", i)
		targets = append(targets, host)
		if i%2 == 0 {
			excludes = append(excludes, fmt.Sprintf("host-%d.example.net", i))
		}
	}

	opts := types.DefaultOptions()
	opts.Targets = targets
	opts.ExcludeTargets = excludes

	provider, err := New(&Options{Options: opts})
	require.NoError(t, err)
	t.Cleanup(provider.Close)

	require.Equal(t, int64(count/2), provider.Count())
}
