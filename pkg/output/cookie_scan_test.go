package output

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// cookieHeaderValue is the value of one Cookie or Set-Cookie header, stopping
// at a quote so a curl -H 'Cookie: ...' does not swallow the rest of the line.
// It is the matcher the oracle below and the corpus tests compare against; the
// writer no longer uses it.
var cookieHeaderValue = regexp.MustCompile(`(?i)((?:Cookie|Set-Cookie)\s*:\s*)([^"'\r\n]*)`)

// redactCookieHeadersWithRegexp is the implementation scanCookieHeaders
// replaces: it redacts the value of every Cookie and Set-Cookie header with the
// regexp the writer used before. It is kept as the oracle the scanner must
// agree with, because a scanner that missed a header would leave a credential
// in the output.
func redactCookieHeadersWithRegexp(data string, patterns []*regexp.Regexp) string {
	return cookieHeaderValue.ReplaceAllStringFunc(data, func(match string) string {
		parts := cookieHeaderValue.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + applyRedact(parts[2], patterns)
	})
}

// cookieCorpus is every shape of header the regexp could match, plus the shapes
// it could not: the name inside another word, no colon, a name at the very end
// of the body, whitespace between the name and the colon, a quoted value, two
// headers on one line, and line endings other than CRLF.
func cookieCorpus() []string {
	return []string{
		"",
		"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET / HTTP/1.1\r\nCookie: session=abcdef1234567890; theme=dark\r\n\r\n",
		"GET / HTTP/1.1\r\ncookie: session=abcdef1234567890\r\n\r\n",
		"GET / HTTP/1.1\r\nCOOKIE: session=abcdef1234567890\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abcdef1234567890; Path=/; HttpOnly\r\n\r\n",
		"HTTP/1.1 200 OK\r\nset-cookie: sid=abcdef1234567890\r\nset-cookie: two=2222222222\r\n\r\n",
		"Cookie: a=1\r\nCookie: b=2\r\n",
		"Cookie: \"quoted value\"\r\n",
		"Cookie: 'single quoted'\r\n",
		"Cookie:\r\n",
		"Cookie: \r\n",
		"Cookie : spaced=1\r\n",
		"Cookie\t:\ttabbed=1\r\n",
		"Cookie\n:\nnewline=1\r\n",
		"Set-Cookie: x=1\nCookie: y=2\n",
		"no-cookie-here: value\r\n",
		"the word cookie appears in prose\r\n",
		"the word cookie appears in prose\r\nCookie: real=1\r\n",
		"cooki: not a name\r\n",
		"Set-Cookie\r\n",
		"trailing Cookie",
		"trailing Cookie:",
		"trailing Cookie: value",
		"Cookie: value without line end",
		"Cookie: one=1; two=2\r\nCookie: three=3; four=4\r\n",
		"HTTP/1.1 200 OK\r\n\r\nCookie: in-body=1\r\n",
		"Cookie: héllo=wörld\r\n",
		"Cookie: \x00binary\x01\r\n",
		"Cookiex: not-a-cookie\r\n",
		"X-Cookie: also-not\r\n",
		"Cookie: a=b\r\nContent-Length: 0\r\nCookie: c=d\r\n",
		// A name spelled with the Kelvin sign folds to k, and the regexp
		// matched it; a vertical tab is not whitespace to \s and the regexp
		// did not.
		"Coo\u212aie: session=abc;theme=dark\r\n",
		"Cookie=Cookie\v:secret",
	}
}

func TestScanCookieHeadersMatchesRegexp(t *testing.T) {
	patterns := compileRedactPatterns(defaultRedactKeys)
	cookiePatterns := patterns.cookies

	for _, body := range cookieCorpus() {
		want := redactCookieHeadersWithRegexp(body, cookiePatterns)
		require.Equal(t, want, redactCookieHeaderValues(body, cookiePatterns), "body %q", body)

		// The scan the query redaction uses must find the same value ranges.
		locs := cookieHeaderValue.FindAllStringSubmatchIndex(body, -1)
		matches := scanCookieHeaders(body)
		require.Equal(t, len(locs), len(matches), "match count for %q", body)
		for i, loc := range locs {
			require.Equal(t, loc[4], matches[i].valueStart, "value start %d for %q", i, body)
			require.Equal(t, loc[5], matches[i].valueEnd, "value end %d for %q", i, body)
		}
	}
}

// The names, the whitespace between them and the colon, and the bytes that end
// a value are each a small set, so this walks their combinations rather than
// trusting a hand-written corpus to have covered them.
func TestScanCookieHeadersMatchesRegexpOnCombinations(t *testing.T) {
	cookiePatterns := compileRedactPatterns(defaultRedactKeys).cookies

	names := []string{"Cookie", "cookie", "COOKIE", "cOoKiE", "Set-Cookie", "set-cookie", "SET-COOKIE"}
	gaps := []string{"", " ", "\t", "  ", "\n", "\r\n", " \t "}
	values := []string{"", "a=1", "session=abcdef1234567890; theme=dark", `"quoted"`, "'single'", "a=1\r\nB: c", "a=1\nB: c", "héllo=wörld"}

	for _, name := range names {
		for _, before := range gaps {
			for _, after := range gaps {
				for _, value := range values {
					body := "X: y\r\n" + name + before + ":" + after + value + "\r\nZ: w\r\n"
					require.Equal(t,
						redactCookieHeadersWithRegexp(body, cookiePatterns),
						redactCookieHeaderValues(body, cookiePatterns),
						"body %q", body,
					)

					locs := cookieHeaderValue.FindAllStringSubmatchIndex(body, -1)
					matches := scanCookieHeaders(body)
					require.Equal(t, len(locs), len(matches), "count for %q", body)
					for i, loc := range locs {
						require.Equal(t, loc[4], matches[i].valueStart, "start for %q", body)
						require.Equal(t, loc[5], matches[i].valueEnd, "end for %q", body)
					}
				}
			}
		}
	}
}

// Several headers in one body must each be found, and the scan must continue
// from the end of the value it just read rather than from its start.
func TestScanCookieHeadersFindsEveryHeader(t *testing.T) {
	body := "Cookie: Authorization=aaa111\r\nSet-Cookie: X-Api-Key=bbb222\r\nCookie: Authorization=ccc333\r\n"
	matches := scanCookieHeaders(body)
	require.Len(t, matches, 3)
	require.Equal(t, "Authorization=aaa111", body[matches[0].valueStart:matches[0].valueEnd])
	require.Equal(t, "X-Api-Key=bbb222", body[matches[1].valueStart:matches[1].valueEnd])
	require.Equal(t, "Authorization=ccc333", body[matches[2].valueStart:matches[2].valueEnd])

	redacted := redactCookieHeaderValues(body, compileRedactPatterns(defaultRedactKeys).cookies)
	require.NotContains(t, redacted, "aaa111")
	require.NotContains(t, redacted, "bbb222")
	require.NotContains(t, redacted, "ccc333")
	require.Equal(t, 3, strings.Count(redacted, "***"))
}

func BenchmarkScanCookieHeaders(b *testing.B) {
	body := "GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secrettoken1234567890\r\nContent-Type: application/json\r\nAccept: */*\r\n\r\n"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = scanCookieHeaders(body)
	}
}

func BenchmarkScanCookieHeadersRegexp(b *testing.B) {
	body := "GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secrettoken1234567890\r\nContent-Type: application/json\r\nAccept: */*\r\n\r\n"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cookieHeaderValue.FindAllStringSubmatchIndex(body, -1)
	}
}

// The two cases a byte-wise name comparison and a hand-written whitespace set
// got wrong: a name spelled with the Kelvin sign, which the case-insensitive
// regexp folded to k, and a vertical tab, which the regexp class \s does not
// accept. The custom-only key makes the difference visible in the output: when
// the header is found, the cookie value keeps its own fields, and when it is
// not, the query pass masks them.
func TestScanCookieHeadersFoldsUnicodeNamesAndRejectsVerticalTab(t *testing.T) {
	cookiePatterns := compileRedactPatterns([]string{"session"}).cookies

	kelvin := "Coo\u212aie: session=abc;theme=dark\r\n"
	require.Equal(t, redactCookieHeadersWithRegexp(kelvin, cookiePatterns), redactCookieHeaderValues(kelvin, cookiePatterns))
	require.Len(t, scanCookieHeaders(kelvin), 1)
	require.Contains(t, redactCookieHeaderValues(kelvin, cookiePatterns), ";theme=dark")

	verticalTab := "Cookie=Cookie\v:secret"
	require.Equal(t, redactCookieHeadersWithRegexp(verticalTab, cookiePatterns), redactCookieHeaderValues(verticalTab, cookiePatterns))
	require.Empty(t, scanCookieHeaders(verticalTab))

	// Form feed stays whitespace, because the regexp accepted it.
	formFeed := "Cookie\f:session=abc\r\n"
	require.Equal(t, redactCookieHeadersWithRegexp(formFeed, cookiePatterns), redactCookieHeaderValues(formFeed, cookiePatterns))
	require.Len(t, scanCookieHeaders(formFeed), 1)
}
