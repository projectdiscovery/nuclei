package output

import (
	"math/rand"
	"regexp"
	"testing"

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
	for _, key := range []string{"Authorization", "X-Api-Key", "Cookie", "Set-Cookie", "Proxy-Authorization", "a.b*c", "Sessão"} {
		for _, body := range headerCorpus() {
			require.Equal(t,
				redactHeaderValueWithRegexp(body, key),
				redactHeaderValue(body, key),
				"key %q body %q", key, body,
			)
		}
	}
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
	}
	keys := []string{"Authorization", "X-Api-Key"}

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
		require.Equal(t, redactHeaderValueWithRegexp(body, key), redactHeaderValue(body, key), "key %q body %q", key, body)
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
