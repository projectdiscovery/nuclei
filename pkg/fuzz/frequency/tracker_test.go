package frequency

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeTargetIPv6WithoutPort(t *testing.T) {
	require.Equal(t, "[::1]:80", normalizeTarget("http://[::1]"))
	require.Equal(t, "[2001:db8::1]:443", normalizeTarget("https://[2001:db8::1]/x"))
	require.Equal(t, "[::1]:8080", normalizeTarget("http://[::1]:8080"))
	require.Equal(t, "example.com:80", normalizeTarget("http://example.com"))
}

func TestNormalizeTargetSchemePrefixAndCase(t *testing.T) {
	require.Equal(t, "httpbin.org", normalizeTarget("httpbin.org"))
	require.Equal(t, "https-api.internal:8443", normalizeTarget("https-api.internal:8443"))
	require.Equal(t, "Example.COM:80", normalizeTarget("HTTP://Example.COM/path"))
	require.Equal(t, "example.com:443", normalizeTarget("HTTPS://example.com/path"))
	require.Equal(t, "http://", normalizeTarget("http://"))
}

func TestMarkParameterConcurrentCountsEveryMark(t *testing.T) {
	const marks = 100

	for round := range 300 {
		tracker := New(DefaultMaxTrackCount, marks)

		var wg sync.WaitGroup
		for range marks {
			wg.Go(func() {
				tracker.MarkParameter("id", "https://example.com/", "tpl")
			})
		}
		wg.Wait()

		require.True(t, tracker.IsParameterFrequent("id", "https://example.com/", "tpl"), "round %d lost marks", round)
		require.False(t, tracker.IsParameterFrequent("other", "https://example.com/", "tpl"))
		tracker.Close()
	}
}

func TestUnmarkParameterResetsCounter(t *testing.T) {
	tracker := New(DefaultMaxTrackCount, 2)
	defer tracker.Close()

	tracker.MarkParameter("id", "https://example.com/", "tpl")
	tracker.MarkParameter("id", "https://example.com/", "tpl")
	require.True(t, tracker.IsParameterFrequent("id", "https://example.com/a", "tpl"), "path must not matter")

	tracker.UnmarkParameter("id", "https://example.com/", "tpl")
	require.False(t, tracker.IsParameterFrequent("id", "https://example.com/", "tpl"))

	tracker.MarkParameter("id", "https://example.com/", "tpl")
	require.False(t, tracker.IsParameterFrequent("id", "https://example.com/", "tpl"), "counter restarts at 1")
}
