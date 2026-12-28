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

// An -eh value may carry a port or be an ip literal. A port in the value
// scopes the exclusion to that port, so excluding example.com:8443 keeps
// example.com on 443 and 8080. A bare ip matches that ip on every port, and
// brackets around an ipv6 literal are punctuation, not a regex character
// class.
func TestExcludeHostPortAndIPLiteral(t *testing.T) {
	cases := []struct {
		name    string
		exclude string
		targets []string
		want    []string
	}{
		{"port scopes the exclusion", "example.com:8443",
			[]string{"http://example.com:8443", "https://example.com", "http://example.com:8080"},
			[]string{"http://example.com:8080", "https://example.com"}},
		{"ip with port", "192.0.2.1:8443",
			[]string{"http://192.0.2.1:8443", "http://192.0.2.1:8080", "https://192.0.2.1"},
			[]string{"http://192.0.2.1:8080", "https://192.0.2.1"}},
		{"bare ipv6 excludes every port", "2001:db8::1",
			[]string{"http://[2001:db8::1]", "http://[2001:db8::1]:8443", "http://[2001:db8::10]"},
			[]string{"http://[2001:db8::10]"}},
		{"bracketed ipv6 is not a character class", "[2001:db8::1]",
			[]string{"http://[2001:db8::1]", "http://[2001:db8::10]"},
			[]string{"http://[2001:db8::10]"}},
		{"literal url with ipv6 and port", "http://[2001:db8::1]:8080",
			[]string{"http://[2001:db8::1]:8080", "http://[2001:db8::1]:9090", "http://[2001:db8::10]:8080"},
			[]string{"http://[2001:db8::10]:8080", "http://[2001:db8::1]:9090"}},
		{"literal url with query string", "http://example.com/?a=1",
			[]string{"http://example.com/", "http://example.com.evil.org/"},
			[]string{"http://example.com.evil.org/"}},
		{"scheme-less host port with path", "example.com:8443/path",
			[]string{"http://example.com:8443/path", "http://example.com:8443/other", "http://example.com:8080/path"},
			[]string{"http://example.com:8080/path"}},
		{"bracket regex keeps regex semantics", "[ab]/?",
			[]string{"http://a.test", "http://c.test"},
			[]string{"http://c.test"}},
		{"default http port matches a port-scoped exclusion", "example.com:80",
			[]string{"http://example.com:80", "http://example.com:8080"},
			[]string{"http://example.com:8080"}},
		{"default https port matches a port-scoped exclusion", "example.com:443",
			[]string{"https://example.com", "http://example.com"},
			[]string{"http://example.com"}},
		{"bracketed ipv6 with port and path", "[2001:db8::1]:8443/path",
			[]string{"http://[2001:db8::1]:8443/path", "http://[2001:db8::1]:8080/path", "http://[2001:db8::10]:8443/path"},
			[]string{"http://[2001:db8::10]:8443/path", "http://[2001:db8::1]:8080/path"}},
		{"bracketed ipv6 with port", "[2001:db8::1]:8443",
			[]string{"http://[2001:db8::1]:8443", "http://[2001:db8::1]", "http://[2001:db8::10]"},
			[]string{"http://[2001:db8::10]", "http://[2001:db8::1]"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			input := newExcludeTestProvider(t, c.targets...)
			input.Del("", c.exclude)
			require.Equal(t, c.want, remainingInputs(input))
		})
	}
}

// An input added after the exclusions were applied is refused when it collapses
// onto an excluded entry, whatever form the caller passes: the entry is gone
// from the map, so a later insert would otherwise reach the scan.
func TestSetWithExclusionsRefusesACollapsedExclusion(t *testing.T) {
	input := newExcludeTestProvider(t, "https://keep.example.com/", "https://drop.example.com/")
	input.Del("", "drop.example.com")

	require.NoError(t, input.SetWithExclusions("", "https://Drop.Example.com:443/"))
	require.Equal(t, []string{"https://keep.example.com/"}, remainingInputs(input))
}

// TestIterateFiltersWhenAnExclusionRemovalFails covers the state a failed
// removal leaves behind: the key is recorded as excluded but its entry is still
// in the map, so the iteration has to filter it by key instead of trusting that
// the entry is gone. A store cannot be made to fail one delete while still
// scanning its entries, so the state is set here rather than provoked.
func TestIterateFiltersWhenAnExclusionRemovalFails(t *testing.T) {
	input := newExcludeTestProvider(t, "https://excluded.test/", "https://kept.test/")

	meta := contextargs.NewMetaInput()
	meta.Input = "https://excluded.test/"
	key, err := meta.MarshalString()
	require.NoError(t, err)

	input.excludedHosts[key] = struct{}{}

	// Without a failed removal the entry would have been deleted, so the fast
	// path is what answers when the map still holds it.
	require.Equal(t, []string{"https://excluded.test/", "https://kept.test/"}, remainingInputs(input))

	input.exclusionsIncomplete = true
	require.Equal(t, []string{"https://kept.test/"}, remainingInputs(input),
		"an entry whose removal failed is still excluded from the scan")
}

// TestRecordExclusionCountsATargetItCouldNotRemove covers the count a failed
// removal leaves behind. The target is excluded from the scan either way, so it
// has to leave the loaded count too, or Count reports more targets than the
// iteration yields.
func TestRecordExclusionCountsATargetItCouldNotRemove(t *testing.T) {
	input := newExcludeTestProvider(t, "https://excluded.test/")

	meta := contextargs.NewMetaInput()
	meta.Input = "https://excluded.test/"
	key, err := meta.MarshalString()
	require.NoError(t, err)

	// Closing the store makes the removal fail, which is what a write that
	// cannot reach the disk looks like to the provider.
	require.NoError(t, input.hostMap.Close())

	input.recordExclusion(key)

	require.True(t, input.exclusionsIncomplete, "the removal failed and the entry is still there")
	require.EqualValues(t, 0, input.Count(), "an excluded target is not loaded work")
	require.EqualValues(t, 1, input.excludedCount)
}

// TestExclusionsCoverTargetsAddedLater covers a target that arrives after the
// exclusions were applied, which is what the Uncover metadata path does. It
// matches an exclusion by subdomain, so its key is not one that was removed,
// and it still has to be refused rather than stored and scanned.
func TestExclusionsCoverTargetsAddedLater(t *testing.T) {
	input := newExcludeTestProvider(t, "https://kept.test/")

	// Nothing stored matches, so no key is removed: only the exclusion index can
	// refuse the later target.
	input.excludeTargets([]string{"example.com"})

	later := contextargs.NewMetaInput()
	later.Input = "https://api.example.com/"
	input.setItem(later, nil)

	require.EqualValues(t, 1, input.skippedCount, "the subdomain falls under the exclusion")
	require.Equal(t, []string{"https://kept.test/"}, remainingInputs(input))
}

// TestExclusionCoversWebSocketDefaultPorts pins the default ports the index
// stores for ws and wss against the port an input is read with. The index keeps
// 80 for ws://example.com and 443 for wss://example.com, so an input written the
// same way has to answer with the same port or the exclusion never matches, and
// an input on an explicit port still has to stay uncovered.
func TestExclusionCoversWebSocketDefaultPorts(t *testing.T) {
	for _, tc := range []struct {
		excluded string
		covered  string
		open     string
	}{
		{"ws://example.com", "ws://example.com", "ws://example.com:8080"},
		{"wss://example.com", "wss://example.com", "wss://example.com:8443"},
	} {
		t.Run(tc.excluded, func(t *testing.T) {
			index := newExcludeIndex()
			index.addValue(tc.excluded)

			covered := contextargs.NewMetaInput()
			covered.Input = tc.covered
			require.True(t, index.matchInput(covered), "%s is excluded by %s", tc.covered, tc.excluded)

			open := contextargs.NewMetaInput()
			open.Input = tc.open
			require.False(t, index.matchInput(open), "%s carries its own port and is not covered", tc.open)
		})
	}
}

// A target pinned to an excluded address is covered even when its own host is a
// name: -eh on an address has to reach a target that only reaches it through
// -ip, and the port the exclusion carries applies to the pinned address the
// same way it does to an address literal.
func TestExclusionCoversAPinnedAddress(t *testing.T) {
	index := newExcludeIndex()
	index.addValue("192.0.2.7")

	pinned := contextargs.NewMetaInput()
	pinned.Input = "https://pinned.test/"
	pinned.CustomIP = "192.0.2.7"
	require.True(t, index.matchInput(pinned), "the target is pinned to the excluded address")

	other := contextargs.NewMetaInput()
	other.Input = "https://pinned.test/"
	other.CustomIP = "192.0.2.8"
	require.False(t, index.matchInput(other), "another pinned address is not excluded")

	scoped := newExcludeIndex()
	scoped.addValue("192.0.2.7:8443")
	onAnotherPort := contextargs.NewMetaInput()
	onAnotherPort.Input = "https://pinned.test/"
	onAnotherPort.CustomIP = "192.0.2.7"
	require.False(t, scoped.matchInput(onAnotherPort), "the exclusion's port applies to the pinned address too")
}

// The same pinned-address rule has to hold for a target inserted after the
// exclusions are applied, which is the path a later input takes.
func TestExclusionsCoverAPinnedTargetAddedLater(t *testing.T) {
	input := newExcludeTestProvider(t, "https://kept.test/")

	input.excludeTargets([]string{"192.0.2.7"})

	later := contextargs.NewMetaInput()
	later.Input = "https://pinned.test/"
	later.CustomIP = "192.0.2.7"
	input.setItem(later, nil)

	require.EqualValues(t, 1, input.skippedCount, "the pinned target falls under the exclusion")
	require.Equal(t, []string{"https://kept.test/"}, remainingInputs(input))
}

// A regex value matches the Host as written. The entry is stored under the
// collapsed form, which lowercases the host and drops a default port, so
// reading the host from the stored key made `example\.com:443` never match
// https://example.com:443/path and left the target in the scan.
func TestRegexExclusionMatchesHostAsWritten(t *testing.T) {
	input := newExcludeTestProvider(t, "https://example.com:443/path", "https://kept.test/")

	input.excludeTargets([]string{`example\.com:443`})

	require.Equal(t, []string{"https://kept.test/"}, remainingInputs(input))
}

// A regex value has to match both readings of the Host. Reading only the Host as
// supplied fixes example\.com:443 but leaves an anchored pattern that matched
// the collapsed Host with nothing to match: \.internal$ never reaches
// https://api.internal:443/, whose supplied Host is api.internal:443, and a
// lowercase pattern never reaches a host written in upper case.
func TestRegexExclusionMatchesBothHostForms(t *testing.T) {
	anchored := newExcludeTestProvider(t, "https://api.internal:443/", "https://kept.test/")
	anchored.excludeTargets([]string{`\.internal$`})
	require.Equal(t, []string{"https://kept.test/"}, remainingInputs(anchored),
		"an anchored pattern still reaches a default port the key drops")

	lowercase := newExcludeTestProvider(t, "https://API.internal/", "https://kept.test/")
	lowercase.excludeTargets([]string{`\.internal$`})
	require.Equal(t, []string{"https://kept.test/"}, remainingInputs(lowercase),
		"a lowercase pattern still reaches a host written in upper case")

	otherPort := newExcludeTestProvider(t, "https://api.internal:8443/", "https://kept.test/")
	otherPort.excludeTargets([]string{`\.internal$`})
	require.Equal(t, []string{"https://api.internal:8443/", "https://kept.test/"}, remainingInputs(otherPort),
		"a port that is not the default stays part of the Host, as it does on dev")
}
