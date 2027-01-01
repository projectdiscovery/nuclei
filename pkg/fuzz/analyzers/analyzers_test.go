package analyzers

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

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

func TestSetValueAndRebuildKeepsQuotedSemicolonCookies(t *testing.T) {
	tests := []struct {
		name, header, key, want string
	}{
		{
			name:   "fuzz another cookie",
			header: `sid=abc; consent={"note":"a;b"}; lang=en`,
			key:    "sid",
			want:   `sid=probe; consent={"note":"a;b"}; lang=en`,
		},
		{
			name:   "fuzz the quoted cookie",
			header: `sid=abc; consent={"note":"a;b"}; lang=en`,
			key:    "consent",
			want:   `sid=abc; consent=probe; lang=en`,
		},
		{
			name:   "cookie text in a quoted value",
			header: `sid=abc; consent="x; consent=off; z=y"; lang=en`,
			key:    "consent",
			want:   `sid=abc; consent=probe; lang=en`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
			require.NoError(t, err)
			raw.Header.Set("Cookie", test.header)

			rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
				Request:   raw,
				Component: parsedCookieComponent(t, raw),
				Key:       test.key,
			}, "probe")
			require.NoError(t, err)
			require.Equal(t, test.want, rebuilt.Header.Get("Cookie"))
		})
	}
}

func TestSetValueAndRebuildKeepsCookiesAroundRebuiltPayload(t *testing.T) {
	tests := []struct {
		name, payload, key, want string
	}{
		{
			name:    "unmatched quote, fuzz the payload cookie",
			payload: `"><x`,
			key:     "sid",
			want:    `sid=probe; lang=en; auth=tok`,
		},
		{
			name:    "unmatched quote, fuzz a cookie after it",
			payload: `"><x`,
			key:     "lang",
			want:    `sid="><x; lang=probe; auth=tok`,
		},
		{
			name:    "semicolon, fuzz the payload cookie",
			payload: `a;b`,
			key:     "sid",
			want:    `sid=probe; lang=en; auth=tok`,
		},
		{
			name:    "semicolon, fuzz a cookie after it",
			payload: `a;b`,
			key:     "auth",
			want:    `sid=a;b; lang=en; auth=probe`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/", nil)
			require.NoError(t, err)
			raw.Header.Set("Cookie", "sid=abc; lang=en; auth=tok")

			// the live request is what an earlier probe's Rebuild produced
			first := parsedCookieComponent(t, raw)
			live, err := SetValueAndRebuild(fuzz.GeneratedRequest{
				Request:   raw,
				Component: first,
				Key:       "sid",
			}, test.payload)
			require.NoError(t, err)

			rebuilt, err := SetValueAndRebuild(fuzz.GeneratedRequest{
				Request:   live,
				Component: parsedCookieComponent(t, raw),
				Key:       test.key,
			}, "probe")
			require.NoError(t, err)
			require.Equal(t, test.want, rebuilt.Header.Get("Cookie"))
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
