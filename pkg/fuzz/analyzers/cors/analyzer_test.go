package cors

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/retryablehttp-go"
)

func TestAnalyzerRegistered(t *testing.T) {
	require.NotNil(t, analyzers.GetAnalyzer("cors"))
	require.Equal(t, "cors", (&Analyzer{}).Name())
}

func TestTestOrigins(t *testing.T) {
	const canary = "https://abc.corscanary.example"

	noHost := TestOrigins("", canary)
	require.Contains(t, noHost, canary)
	require.Contains(t, noHost, "null")

	withHost := TestOrigins("app.example.com", canary)
	require.Contains(t, withHost, "https://app.example.com.corscanary.example")
	require.Greater(t, len(withHost), len(noHost))
}

func TestAnalyzeCORS(t *testing.T) {
	const origin = "https://abc.corscanary.example"

	t.Run("reflected origin with credentials is critical", func(t *testing.T) {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Allow-Credentials", "true")
		reason, vuln := AnalyzeCORS(h, origin)
		require.True(t, vuln)
		require.Contains(t, reason, "Credentials")
	})

	t.Run("reflected origin without credentials still flagged", func(t *testing.T) {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", origin)
		reason, vuln := AnalyzeCORS(h, origin)
		require.True(t, vuln)
		require.NotContains(t, reason, "Credentials")
	})

	t.Run("null origin reflected", func(t *testing.T) {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", "null")
		_, vuln := AnalyzeCORS(h, "null")
		require.True(t, vuln)
	})

	t.Run("wildcard is not flagged as origin reflection", func(t *testing.T) {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", "*")
		_, vuln := AnalyzeCORS(h, origin)
		require.False(t, vuln)
	})

	t.Run("legit origin echoing back our canary not present", func(t *testing.T) {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", "https://trusted.example.com")
		_, vuln := AnalyzeCORS(h, origin)
		require.False(t, vuln)
	})

	t.Run("no ACAO header", func(t *testing.T) {
		h := http.Header{}
		h.Set("Content-Type", "application/json")
		_, vuln := AnalyzeCORS(h, origin)
		require.False(t, vuln)
	})

	t.Run("nil and empty inputs are safe", func(t *testing.T) {
		_, vuln := AnalyzeCORS(nil, origin)
		require.False(t, vuln)
		_, vuln = AnalyzeCORS(http.Header{}, "")
		require.False(t, vuln)
	})
}

// A probe runs on the client the scan reuses, and a chain that runs on its own
// deadline leaves that client without a clock. A host that never answers would
// then hold the analyzer, and the worker behind it, for good.
func TestAnalyzeBoundsAProbeOnASilentHost(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})

	raw, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/?q=1", nil)
	require.NoError(t, err)
	query := component.NewQuery()
	parsed, err := query.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)

	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	client.HTTPClient.Timeout = 0 // the clock a chain on its own deadline leaves behind

	done := make(chan struct{})
	go func() {
		_, _, _ = (&Analyzer{}).Analyze(&analyzers.Options{
			FuzzGenerated: fuzz.GeneratedRequest{Request: raw, Component: query, Key: "q", OriginalValue: "1"},
			HttpClient:    client,
			ProbeTimeout:  200 * time.Millisecond,
		})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a cors probe on a host that never answers has to end at its probe timeout")
	}
}

// A server can echo the origin it was sent in another of its legal forms: an
// absolute name with a trailing dot, the default port written out, or a
// trailing slash. Each of those is the same origin, and a string comparison
// reports the reflection as absent.
func TestAnalyzeCORSMatchesTheOriginItWasSent(t *testing.T) {
	const origin = "https://abc123.corscanary.example"
	for _, acao := range []string{
		origin,
		"https://abc123.corscanary.example.",
		"https://abc123.corscanary.example:443",
		"https://abc123.corscanary.example/",
		"HTTPS://ABC123.CORSCANARY.EXAMPLE",
	} {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", acao)
		_, hit := AnalyzeCORS(h, origin)
		require.True(t, hit, "an origin echoed back as %q was not read as the origin that was sent", acao)
	}
	for _, acao := range []string{
		"https://abc123.corscanary.example.evil",
		"https://abc123.corscanary.example:8443",
		"http://abc123.corscanary.example",
		"https://abc123.corscanary.example/path",
	} {
		h := http.Header{}
		h.Set("Access-Control-Allow-Origin", acao)
		_, hit := AnalyzeCORS(h, origin)
		require.False(t, hit, "a different origin was read as the one that was sent: %s", acao)
	}
	// the "null" origin is not a URL and is compared as it was sent
	h := http.Header{}
	h.Set("Access-Control-Allow-Origin", "null")
	_, hit := AnalyzeCORS(h, "null")
	require.True(t, hit, "the null origin was not matched against itself")
}
