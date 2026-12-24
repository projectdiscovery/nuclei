package output

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// redactHeaderValueWithRegexp is the implementation the scan replaces: one
// regexp pass per key. It is the oracle every test here compares against,
// because a scan that masks less than the regexp would leave a credential in
// the output.
func redactHeaderValueWithRegexp(data, key string) string {
	pattern := regexp.MustCompile(`(?i)(` + regexp.QuoteMeta(key) + `\s*:\s*["']?)([^"'&\r\n]+)(["'\r\n]|$)`)
	return pattern.ReplaceAllString(data, `$1***$3`)
}

func headerCorpus() []string {
	return []string{
		"",
		"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secrettoken1234567890\r\n\r\n",
		"GET /login HTTP/1.1\r\nHost: example.com\r\nauthorization: bearer secrettoken1234567890\r\n\r\n",
		"GET /login HTTP/1.1\r\nHost: example.com\r\naUtHoRiZaTiOn: Bearer abc\r\n\r\n",
		"Authorization: value",
		"Authorization:",
		"Authorization: ",
		"Authorization:\r\n",
		"Authorization:   \r\n",
		"Authorization : spaced\r\n",
		"Authorization\t:\ttabbed\r\n",
		"Authorization\n:\nnewline\r\n",
		"Authorization: \"quoted value\"\r\n",
		"Authorization: 'single quoted'\r\n",
		"Authorization: a&b\r\n",
		"Authorization: a=b&c=d\r\n",
		"Authorization: one\r\nAuthorization: two\r\n",
		"Authorization: one; other=1\r\n",
		"the word authorization appears in prose\r\n",
		"authorizationx: not this key\r\n",
		"X-Authorization: not this key either\r\n",
		"Authorization: héllo wörld\r\n",
		"Authorization:\x00binary\x01\r\n",
		"Authorization: trailing without line end",
		"Authorization: value\r\nContent-Length: 0\r\nAuthorization: second\r\n",
		"{\"authorization\":\"Bearer abc\"}",
		"Authorization: a\rb\r\n",
	}
}

func TestHeaderScanMatchesRegexpOnCorpus(t *testing.T) {
	for _, key := range []string{"Authorization", "X-Api-Key", "Cookie", "Set-Cookie", "Proxy-Authorization", "a.b*c", "Sessão", "", "\uFFFD", "X&Key", " "} {
		for _, body := range headerCorpus() {
			require.Equal(t,
				redactHeaderValueWithRegexp(body, key),
				scanHeaderValue(body, key),
				"key %q body %q", key, body,
			)
		}
	}
}

// scanHeaderValue runs one key through the production entry point, so the tests
// cover the dispatch that sends keys the scan cannot resume past to the regexp
// built for them.
func scanHeaderValue(data, key string) string {
	set := compileRedactPatterns([]string{key})
	present := make([]bool, len(set.keys))
	for i := range present {
		present[i] = true
	}
	return redactHeaderValues(data, set, present)
}

// The regexp allows whitespace, a quote and a terminator to combine in ways a
// hand-written scan gets wrong, so this walks random bodies built from exactly
// the bytes that matter: the key's own letters, the colon, the whitespace
// class, quotes, the ampersand, the terminators, a letter and a digit.
func TestHeaderScanMatchesRegexpOnRandomBodies(t *testing.T) {
	alphabet := []string{
		"A", "u", "t", "h", "o", "r", "i", "z", "a", "n",
		":", " ", "\t", "\n", "\r", "\f", "\v",
		"\"", "'", "&", "=", "x", "1", "\u212a", "\u00e9",
		"\xff", "\uFFFD", "\u00c3",
	}
	keys := []string{"Authorization", "X-Api-Key", "", "\uFFFD", "X&Key", " "}

	rng := rand.New(rand.NewSource(20261213))
	for iteration := 0; iteration < 60000; iteration++ {
		body := ""
		if rng.Intn(2) == 0 {
			body = keys[rng.Intn(len(keys))]
			if rng.Intn(2) == 0 {
				body = "AUTHORIZATION"
			}
		}
		for n := rng.Intn(12); n > 0; n-- {
			body += alphabet[rng.Intn(len(alphabet))]
		}
		key := keys[rng.Intn(len(keys))]
		require.Equal(t, redactHeaderValueWithRegexp(body, key), scanHeaderValue(body, key), "key %q body %q", key, body)
	}
}

// Each of these bodies was masked by the regexp and left partly or wholly
// unmasked by the scan. The expected output is written out literally rather
// than only compared against the oracle, because the point of every case is
// that a credential must not reach the output.
func TestHeaderScanMasksWhereTheRegexpMasks(t *testing.T) {
	cases := []struct {
		name string
		key  string
		body string
		want string
	}{
		{
			name: "empty key",
			key:  "",
			body: "X-Secret: secret\r\n",
			want: "X-Secret: ***\r\n",
		},
		{
			// The regexp leaves this alone, and so must the scan: the byte
			// after the first of the two bytes of é is not a U+FFFD character.
			name: "key that is itself U+FFFD",
			key:  "\uFFFD",
			body: "\u00e9: secret\r\n",
			want: "\u00e9: secret\r\n",
		},
		{
			name: "ampersand inside the key",
			key:  "X&Key",
			body: "X&Key: reject X&Key: secret\r\n",
			want: "X&Key: reject X&Key: ***\r\n",
		},
		{
			name: "whitespace then carriage return",
			key:  "Authorization",
			body: "Authorization: \r\n &",
			want: "Authorization:***\r\n &",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanHeaderValue(tc.body, tc.key)
			require.Equal(t, tc.want, got)
			require.Equal(t, redactHeaderValueWithRegexp(tc.body, tc.key), got)
			if tc.want != tc.body {
				require.NotContains(t, got, "secret")
			}
		})
	}
}

// A key made of whitespace matches at almost every byte of a whitespace-heavy
// body, and every match used to walk the whitespace run after it, so the scan
// retried the same run once per byte: 4KB took 7ms, 16KB 88ms and 64KB 1.5s.
// Keys holding whitespace now take the regexp built for them, which is linear.
func TestHeaderScanStaysLinearOnWhitespaceKeys(t *testing.T) {
	body := strings.Repeat(" ", 64*1024) + "x"
	for _, key := range []string{" ", "  ", "\t", "x "} {
		start := time.Now()
		got := scanHeaderValue(body, key)
		elapsed := time.Since(start)
		require.Equal(t, redactHeaderValueWithRegexp(body, key), got, "key %q", key)
		require.Less(t, elapsed, 250*time.Millisecond, "key %q took %s", key, elapsed)
	}
}

// Every present key is masked in one pass over the body, and a key the presence
// check ruled out is not looked for.
func TestRedactHeaderValuesMasksEveryPresentKey(t *testing.T) {
	set := compileRedactPatterns(defaultRedactKeys)
	present := make([]bool, len(set.keysLower))
	for i, key := range set.keysLower {
		if key == "authorization" || key == "x-api-key" {
			present[i] = true
		}
	}

	body := "Authorization: aaa111\r\nX-Api-Key: bbb222\r\nHost: example.com\r\n"
	redacted := redactHeaderValues(body, set, present)
	require.NotContains(t, redacted, "aaa111")
	require.NotContains(t, redacted, "bbb222")
	require.Contains(t, redacted, "Host: example.com")
	require.Equal(t, 2, countMasks(redacted))
}

func countMasks(s string) int {
	count := 0
	for i := 0; i+3 <= len(s); i++ {
		if s[i] == '*' && s[i+1] == '*' && s[i+2] == '*' {
			count++
		}
	}
	return count
}

func BenchmarkRedactHeaderValueScan(b *testing.B) {
	body := "GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secrettoken1234567890\r\nContent-Type: application/json\r\n\r\n"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = redactHeaderValue(body, "authorization")
	}
}

func BenchmarkRedactHeaderValueRegexp(b *testing.B) {
	// The pattern is compiled once here, as the writer compiles it once per
	// scan, so this measures the pass and not the compile.
	pattern := regexp.MustCompile(`(?i)(` + regexp.QuoteMeta("Authorization") + `\s*:\s*["']?)([^"'&\r\n]+)(["'\r\n]|$)`)
	body := "GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secrettoken1234567890\r\nContent-Type: application/json\r\n\r\n"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pattern.ReplaceAllString(body, `$1***$3`)
	}
}

// The key that is matched is the one the operator wrote, not its lowercase
// form. Lowercasing is not the relation a case-insensitive regexp uses: U+0130
// folds to itself but lowercases to "i", so a writer that matched the
// lowercased key would miss a header the regexp masked.
func TestHeaderScanMatchesKeyAsWritten(t *testing.T) {
	for _, key := range []string{"\u0130", "Sess\u00e3o", "X-Key"} {
		set := compileRedactPatterns([]string{key})
		present := make([]bool, len(set.keys))
		for i := range present {
			present[i] = true
		}

		for _, body := range []string{
			key + ": secret\r\n",
			"Host: example.com\r\n" + key + ": secret\r\n",
			strings.ToLower(key) + ": secret\r\n",
			key + "=secret&other=1",
		} {
			require.Equal(t,
				redactHeaderValueWithRegexp(body, key),
				redactHeaderValues(body, set, present),
				"key %q body %q", key, body,
			)
		}

		// The value behind the key really is masked, not just left alone.
		require.NotContains(t, redactHeaderValues(key+": secret\r\n", set, present), "secret", "key %q", key)
	}
}

// A body where many keys each run into the same ampersand must not cost a scan
// of the remaining body per key. Every candidate for a key ends at the same
// byte, so the scan resumes after it. Without that, 8192 keys followed by 8192
// value bytes advance through tens of millions of value bytes. The header after
// the ampersand is what holds the resumption honest: every candidate before it
// is unmasked, and that one is masked.
func TestHeaderScanStaysLinearOnFailedCandidates(t *testing.T) {
	body := strings.Repeat("Authorization:", 8192) + strings.Repeat("A", 8192) + "&\r\nAuthorization: secret\r\n"

	started := time.Now()
	got := redactHeaderValue(body, "Authorization")
	elapsed := time.Since(started)

	require.Equal(t, redactHeaderValueWithRegexp(body, "Authorization"), got,
		"the candidates before the ampersand are unmasked and the header after it is masked")
	require.Contains(t, got, "&\r\nAuthorization: ***\r\n", "the header past the failed candidates is still found")
	require.NotContains(t, got, "secret", "the value behind that header is masked")
	require.Less(t, elapsed, 200*time.Millisecond, "scanning %d bytes took %s", len(body), elapsed)
}

// Handing whitespace back one byte at a time used to rescan the whole suffix
// for every byte of the run, so a colon, a long run of spaces and an ampersand
// cost quadratic time: 32 KB took 220ms. Every start in the run ends at the same
// byte, so that byte is found once. The body is redacted, not just scanned,
// because this is the path a response takes.
func TestHeaderScanStaysLinearOnWhitespaceRunsBeforeABoundary(t *testing.T) {
	set := compileRedactPatterns([]string{"Authorization"})
	for _, size := range []int{4096, 16384, 32768} {
		body := "Authorization:" + strings.Repeat(" ", size) + "&"
		started := time.Now()
		got := redactWithSet(body, set)
		elapsed := time.Since(started)
		require.Equal(t, body, got, "an ampersand cannot close a value, so nothing is masked")
		require.Less(t, elapsed, 200*time.Millisecond, "scanning %d bytes took %s", len(body), elapsed)
	}
}
