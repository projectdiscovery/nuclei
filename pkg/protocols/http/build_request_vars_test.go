package http

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	urlutil "github.com/projectdiscovery/utils/url"
)

func newVarsTestInput(t *testing.T, target string) *contextargs.Context {
	t.Helper()
	return contextargs.NewWithInput(context.Background(), target)
}

// TestDefaultRequestVarsPerTarget pins that the cached variables belong to the
// URL they were built for: two ports are two different targets, and a request
// for one must never render the other's {{Hostname}} or {{BaseURL}}.
func TestDefaultRequestVarsPerTarget(t *testing.T) {
	generator := &requestGenerator{}
	input := newVarsTestInput(t, "https://example.com/app")

	first, err := urlutil.Parse("https://example.com:8443/app")
	require.NoError(t, err)
	second, err := urlutil.Parse("https://example.com:9443/app")
	require.NoError(t, err)

	firstVars := generator.defaultRequestVars(first, false, input)
	secondVars := generator.defaultRequestVars(second, false, input)

	require.Equal(t, "example.com:8443", firstVars["Hostname"])
	require.Equal(t, "https://example.com:8443/app", firstVars["BaseURL"])
	require.Equal(t, "example.com:9443", secondVars["Hostname"])
	require.Equal(t, "https://example.com:9443/app", secondVars["BaseURL"])

	// The first target's map must still be the first target's after the second
	// one was built and cached.
	again := generator.defaultRequestVars(first, false, input)
	require.Equal(t, firstVars, again)
}

// TestDefaultRequestVarsHandsOutACopy pins that a caller cannot write through
// the cache: the map it gets back is its own, including the copy served from a
// cache hit.
func TestDefaultRequestVarsHandsOutACopy(t *testing.T) {
	generator := &requestGenerator{}
	input := newVarsTestInput(t, "https://example.com/app")
	parsed, err := urlutil.Parse("https://example.com:8443/app")
	require.NoError(t, err)

	// The first call builds the map, the second populates the cache, the third
	// is served from it.
	generator.defaultRequestVars(parsed, false, input)
	generator.defaultRequestVars(parsed, false, input)
	fromCache := generator.defaultRequestVars(parsed, false, input)
	fromCache["Hostname"] = "changed.example.com"

	after := generator.defaultRequestVars(parsed, false, input)
	require.Equal(t, "example.com:8443", after["Hostname"], "the cache must not keep a caller's write")
}

// TestDefaultRequestVarsCacheIsBounded pins that a template that builds a
// different URL for every iteration cannot grow the cache without bound.
func TestDefaultRequestVarsCacheIsBounded(t *testing.T) {
	generator := &requestGenerator{}
	input := newVarsTestInput(t, "https://example.com/app")

	for i := 0; i < maxCachedDefaultVars+20; i++ {
		parsed, err := urlutil.Parse(fmt.Sprintf("https://example.com:%d/app", 8000+i))
		require.NoError(t, err)
		// Two calls per target: the cache is populated on the second.
		for call := 0; call < 2; call++ {
			vars := generator.defaultRequestVars(parsed, false, input)
			require.Equal(t, fmt.Sprintf("example.com:%d", 8000+i), vars["Hostname"])
		}
	}

	require.LessOrEqual(t, len(generator.defaultVars), maxCachedDefaultVars,
		"the cache must stop growing at its bound")

	// Past the bound the variables are still correct, just not cached.
	parsed, err := urlutil.Parse("https://example.com:9999/app")
	require.NoError(t, err)
	for call := 0; call < 3; call++ {
		require.Equal(t, "example.com:9999", generator.defaultRequestVars(parsed, false, input)["Hostname"])
	}
}

// TestDefaultRequestVarsTrailingSlash pins that the trailing-slash state is part
// of the key: once the cache holds the map for a URL with a trailing slash, the
// same URL without one must not be served it.
func TestDefaultRequestVarsTrailingSlash(t *testing.T) {
	generator := &requestGenerator{}
	input := newVarsTestInput(t, "https://example.com/app/")
	parsed, err := urlutil.Parse("https://example.com/app/")
	require.NoError(t, err)

	// Two calls populate the cache for the trailing-slash form.
	generator.defaultRequestVars(parsed, true, input)
	withSlash := generator.defaultRequestVars(parsed, true, input)
	require.Len(t, generator.defaultVars, 1, "the trailing-slash form must be cached before the comparison")

	withoutSlash := generator.defaultRequestVars(parsed, false, input)
	require.NotEqual(t, withSlash["BaseURL"], withoutSlash["BaseURL"],
		"the trailing-slash state must not share a cache entry")
	require.Len(t, generator.defaultVars, 1, "the other form must not be served the cached map")

	// The other form is cached under its own key, not instead of the first one.
	generator.defaultRequestVars(parsed, false, input)
	require.Len(t, generator.defaultVars, 2)
}
