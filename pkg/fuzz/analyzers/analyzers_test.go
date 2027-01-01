package analyzers

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

type analyzerTestAuthProvider struct {
	authx.AuthStrategy
}

func (p analyzerTestAuthProvider) LookupAddr(string) []authx.AuthStrategy       { return nil }
func (p analyzerTestAuthProvider) LookupURL(*url.URL) []authx.AuthStrategy      { return nil }
func (p analyzerTestAuthProvider) LookupURLX(*urlutil.URL) []authx.AuthStrategy { return nil }
func (p analyzerTestAuthProvider) GetTemplatePaths() []string                   { return nil }
func (p analyzerTestAuthProvider) PreFetchSecrets() error                       { return nil }

func TestSetValueAndRebuildPreservesRedirectAuthContext(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/?q=x", nil)
	require.NoError(t, err)
	raw = raw.WithContext(httpclientpool.WithRedirectSensitiveHeaders(raw.Context(), map[string]struct{}{"x-cli-key": {}}))
	raw = raw.WithContext(httpclientpool.WithRedirectSecretProvenance(raw.Context(), map[string]struct{}{"x-api-key": {}}, map[string]struct{}{"sid": {}}))
	provider := analyzerTestAuthProvider{}
	raw = raw.WithContext(httpclientpool.WithRedirectAuthProvider(raw.Context(), provider))
	raw.Header.Set("X-API-Key", "secret")

	header := component.NewHeader()
	parsed, err := header.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)

	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{Request: raw, Component: header, Key: "q"}, "probe")
	require.NoError(t, err)
	require.Contains(t, httpclientpool.RedirectSensitiveHeaderNames(rebuilt), "x-cli-key")
	require.NotContains(t, httpclientpool.RedirectSensitiveHeaderNames(rebuilt), "x-api-key")
	require.Contains(t, httpclientpool.RedirectSecretHeaderNames(rebuilt), "x-api-key")
	require.Contains(t, httpclientpool.RedirectSecretCookieNames(rebuilt), "sid")
	require.Equal(t, provider, httpclientpool.RedirectAuthProvider(rebuilt))
	require.Equal(t, "secret", rebuilt.Header.Get("X-API-Key"))
}

func TestSetValueAndRebuildRefreshesLiveCookies(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/?q=x", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "theme=light")

	query := component.NewQuery()
	parsed, err := query.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)
	cloned := query.Clone()

	raw.Header.Set("Cookie", "theme=dark; session=abc123")
	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "q",
	}, "probe")
	require.NoError(t, err)
	require.Equal(t, "dark", cookieValue(t, rebuilt, "theme"))
	require.Equal(t, "abc123", cookieValue(t, rebuilt, "session"))
}

// TestSetValueAndRebuildDropsStaleCookiesOnQueryProbes pins that a query probe
// does not resurrect parse-time cookies after the live request dropped Cookie.
func TestSetValueAndRebuildDropsStaleCookiesOnQueryProbes(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/?q=x", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "session=old")

	cloned := parsedQueryComponent(t, raw)

	raw.Header.Del("Cookie")
	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "q",
	}, "probe")
	require.NoError(t, err)
	require.Empty(t, rebuilt.Header.Get("Cookie"))
	require.Equal(t, 0, len(rebuilt.Cookies()))
}

// TestSetValueAndRebuildPreservesFuzzedCookieHeader pins that fuzzing Cookie as
// a header keeps the probe payload even when the live request no longer has it.
func TestSetValueAndRebuildPreservesFuzzedCookieHeader(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "session=old")
	raw.Header.Set("X-Trace", "1")

	headers := component.NewHeader()
	parsed, err := headers.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)
	cloned := headers.Clone()

	raw.Header.Del("Cookie")
	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "Cookie",
	}, "session=probe")
	require.NoError(t, err)
	require.Equal(t, "session=probe", rebuilt.Header.Get("Cookie"))
	require.Equal(t, "1", rebuilt.Header.Get("X-Trace"))
}

func TestSetValueAndRebuildMergesCookiesAroundFuzzedCookie(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "lang=en")

	cookies := component.NewCookie()
	parsed, err := cookies.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)
	cloned := cookies.Clone()

	raw.Header.Set("Cookie", "lang=en; session=abc123")
	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "lang",
	}, "fr")
	require.NoError(t, err)
	require.Equal(t, "fr", cookieValue(t, rebuilt, "lang"))
	require.Equal(t, "abc123", cookieValue(t, rebuilt, "session"))
}

// TestSetValueAndRebuildDropsStaleCookies pins that a cookie the live request no
// longer sends is not resurrected from the parse-time snapshot: probing "theme"
// must not carry the stale "session" value.
func TestSetValueAndRebuildDropsStaleCookies(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "theme=light; session=abc123")

	cloned := parsedCookieComponent(t, raw)

	// the live request dropped session after the component was parsed
	raw.Header.Set("Cookie", "theme=light")
	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "theme",
	}, "fr")
	require.NoError(t, err)
	require.Equal(t, "theme=fr", rebuilt.Header.Get("Cookie"))
}

// TestSetValueAndRebuildDropsStaleCookiesWithoutCookieHeader covers the extreme
// of the same case: the live request has no Cookie header left, so only the
// fuzzed cookie may survive.
func TestSetValueAndRebuildDropsStaleCookiesWithoutCookieHeader(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "theme=light; session=abc123")

	cloned := parsedCookieComponent(t, raw)

	raw.Header.Del("Cookie")
	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "theme",
	}, "fr")
	require.NoError(t, err)
	require.Equal(t, "theme=fr", rebuilt.Header.Get("Cookie"))
}

// TestSetValueAndRebuildPreservesDuplicateCookieNames pins that duplicate cookie
// names keep their own values and positions, instead of collapsing to whichever
// one a name-keyed map saw last.
func TestSetValueAndRebuildPreservesDuplicateCookieNames(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "sid=1; dup=x; dup=y")

	cloned := parsedCookieComponent(t, raw)

	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "sid",
	}, "probe")
	require.NoError(t, err)
	require.Equal(t, "sid=probe; dup=x; dup=y", rebuilt.Header.Get("Cookie"))
}

// TestSetValueAndRebuildFuzzesEveryDuplicateOfFuzzedCookie documents that when
// the fuzzed name itself is duplicated, every occurrence carries the payload:
// servers disagree on which duplicate wins, so the probe must not depend on it.
func TestSetValueAndRebuildFuzzesEveryDuplicateOfFuzzedCookie(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "dup=x; keep=1; dup=y")

	cloned := parsedCookieComponent(t, raw)

	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "dup",
	}, "probe")
	require.NoError(t, err)
	require.Equal(t, "dup=probe; keep=1; dup=probe", rebuilt.Header.Get("Cookie"))
}

// TestSetValueAndRebuildKeepsPayloadWhenFuzzedCookieRemoved makes sure dropping
// stale cookies never drops the payload itself, which would make the probe
// identical to the baseline request.
func TestSetValueAndRebuildKeepsPayloadWhenFuzzedCookieRemoved(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "theme=light; session=abc123")

	cloned := parsedCookieComponent(t, raw)

	// the live request dropped the very cookie being fuzzed
	raw.Header.Set("Cookie", "session=zzz999")
	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "theme",
	}, "fr")
	require.NoError(t, err)
	require.Equal(t, "session=zzz999; theme=fr", rebuilt.Header.Get("Cookie"))
}

func parsedQueryComponent(t *testing.T, req *retryablehttp.Request) component.Component {
	t.Helper()
	query := component.NewQuery()
	parsed, err := query.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)
	return query.Clone()
}

func parsedCookieComponent(t *testing.T, req *retryablehttp.Request) component.Component {
	t.Helper()
	cookies := component.NewCookie()
	parsed, err := cookies.Parse(req)
	require.NoError(t, err)
	require.True(t, parsed)
	return cookies.Clone()
}

func cookieValue(t *testing.T, req *retryablehttp.Request, name string) string {
	t.Helper()
	cookie, err := req.Cookie(name)
	require.NoError(t, err)
	return cookie.Value
}

// TestSetValueAndRebuildKeepsFuzzedCookiePayloadRaw pins that analyzer probes
// carry the payload byte-for-byte: http.Cookie serialization sanitizes quote,
// semicolon, space and comma bytes that can be deliberate fuzzing payloads, so
// the merged Cookie header must be built from the raw key=value pair.
func TestSetValueAndRebuildKeepsFuzzedCookiePayloadRaw(t *testing.T) {
	for _, payload := range []string{`1' OR '1'='1`, `a"b`, `a;b`, `a b`, `a,b`} {
		t.Run(payload, func(t *testing.T) {
			raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
			require.NoError(t, err)
			raw.Header.Set("Cookie", "session=abc123; theme=light")

			cloned := parsedCookieComponent(t, raw)

			rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
				Request:   raw,
				Component: cloned,
				Key:       "session",
			}, payload)
			require.NoError(t, err)
			require.Equal(t, "session="+payload+"; theme=light", rebuilt.Header.Get("Cookie"))
		})
	}
}

func TestSetValueAndRebuildReplacesPaddedCookieName(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	raw.Header.Set("Cookie", "session =old; theme=light")

	cloned := parsedCookieComponent(t, raw)

	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:   raw,
		Component: cloned,
		Key:       "session",
	}, "new")
	require.NoError(t, err)
	require.Equal(t, "session=new; theme=light", rebuilt.Header.Get("Cookie"))
}

func TestSetValueAndRebuildEscapesXMLProbe(t *testing.T) {
	raw, err := retryablehttp.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader(`<r><a>x &amp; y</a></r>`))
	require.NoError(t, err)
	raw.Header.Set("Content-Type", "application/xml")

	body := component.NewBody()
	parsed, err := body.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)

	rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:       raw,
		Component:     body.Clone(),
		Key:           "r~a",
		OriginalValue: "x & y",
	}, "x & y'")
	require.NoError(t, err)
	data, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, `<r><a>x &amp; y'</a></r>`, string(data))

	rebuilt, err = SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:       raw,
		Component:     body.Clone(),
		Key:           "r~a",
		OriginalValue: "x & y",
	}, "x & y<z/>")
	require.NoError(t, err)
	data, err = io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, `<r><a>x &amp; y<z/></a></r>`, string(data))

	markupRaw, err := retryablehttp.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader(`<r><a>&lt;b/&gt;</a></r>`))
	require.NoError(t, err)
	markupRaw.Header.Set("Content-Type", "application/xml")
	markupBody := component.NewBody()
	parsed, err = markupBody.Parse(markupRaw)
	require.NoError(t, err)
	require.True(t, parsed)

	rebuilt, err = SetValueAndRebuild(fuzz.GeneratedRequest{
		Request:       markupRaw,
		Component:     markupBody.Clone(),
		Key:           "r~a",
		OriginalValue: "<b/>",
	}, "<b/><z/>")
	require.NoError(t, err)
	data, err = io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.Equal(t, `<r><a>&lt;b/&gt;<z/></a></r>`, string(data))
}

// A host name is the same name with or without its trailing dot, and in any
// case: the analyzers decide "did the target point at my canary" with this, so
// a name written as an absolute one must not read as a different host.
func TestSameHost(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"example.com", "example.com", true},
		{"example.com.", "example.com", true},
		{"EXAMPLE.com.", "example.COM", true},
		{"example.com", "example.com.evil", false},
		{"", "example.com", false},
		{"example.com..", "example.com", false},
	} {
		require.Equal(t, tc.same, SameHost(tc.a, tc.b), "SameHost(%q, %q)", tc.a, tc.b)
	}
}
