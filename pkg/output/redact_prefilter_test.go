package output

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// redactReference is the redaction the writer performed before the presence
// prefilter folded the body into a pooled buffer: lowercase the whole body with
// strings.ToLower and search it for each key. It is kept here as the oracle the
// fast path must agree with, because a prefilter that misses a key skips the
// regexes that would have masked a credential.
func redactReference(data string, set compiledRedaction) string {
	if data == "" || set.empty() {
		return data
	}
	lower := strings.ToLower(data)
	longS := strings.ContainsRune(lower, 'ſ')
	present := make([]bool, len(set.keysLower))
	any := false
	for i, key := range set.keysLower {
		present[i] = !isASCII(key) || strings.Contains(lower, key) || (longS && strings.ContainsRune(key, 's'))
		any = any || present[i]
	}
	if !any {
		return data
	}
	data = applyRedact(data, filterPresent(set.headers, present))
	if cookiePatterns := filterPresent(set.cookies, present); len(cookiePatterns) > 0 {
		data = cookieHeaderValue.ReplaceAllStringFunc(data, func(match string) string {
			parts := cookieHeaderValue.FindStringSubmatch(match)
			if len(parts) != 3 {
				return match
			}
			return parts[1] + applyRedact(parts[2], cookiePatterns)
		})
	}
	return redactOutsideCookieValues(data, filterPresent(set.queries, present))
}

// The prefilter must answer exactly what the whole-body lowercase search
// answered, for every shape of body a scan can write: ASCII with a key in any
// case, a key inside a cookie header, a key in a query string, a key that only
// appears as part of a longer word, non-ASCII bodies, and bodies with no key at
// all.
func TestRedactPrefilterMatchesReference(t *testing.T) {
	set := compileRedactPatterns(defaultRedactKeys)

	bodies := []string{
		"",
		"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<html>nothing sensitive</html>",
		"GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secrettoken1234567890\r\n\r\n",
		"GET /login HTTP/1.1\r\nHost: example.com\r\nauthorization: bearer secrettoken1234567890\r\n\r\n",
		"GET /login HTTP/1.1\r\nHost: example.com\r\nAUTHORIZATION: Bearer secrettoken1234567890\r\n\r\n",
		"GET /login HTTP/1.1\r\nHost: example.com\r\naUtHoRiZaTiOn: Bearer secrettoken1234567890\r\n\r\n",
		"GET / HTTP/1.1\r\nCookie: session=abcdef1234567890; theme=dark; lang=en\r\n\r\n",
		"GET / HTTP/1.1\r\nSet-Cookie: sid=abcdef1234567890; Path=/; HttpOnly\r\n\r\n",
		"GET /?password=hunter2&next=/home HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"GET /?PASSWORD=hunter2 HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"X-Api-Key: deadbeef\r\n",
		"the word authorization appears here\r\nAuthorization: Bearer abc\r\n",
		"{\"authorization\":\"Bearer abc\",\"x-api-key\":\"deadbeef\"}",
		"HTTP/1.1 200 OK\r\n\r\n<html>Héllo Wörld, no credentials here</html>",
		"HTTP/1.1 200 OK\r\n\r\n<html>ſome long s and Authoriſation text</html>",
		"HTTP/1.1 200 OK\r\n\r\n<html>İstanbul KELVIN \u212a no key</html>",
		strings.Repeat("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", 4) + strings.Repeat("<div>Hello World</div>", 300),
	}

	for _, body := range bodies {
		require.Equal(t, redactReference(body, set), redactWithSet(body, set), "body: %q", truncateForTest(body))
	}

	// The same agreement holds for a writer carrying extra -redact keys, and
	// for a writer that turned the default keys off.
	extra := compileRedactPatterns(append(append([]string{}, defaultRedactKeys...), "X-Session-Token"))
	for _, body := range bodies {
		require.Equal(t, redactReference(body, extra), redactWithSet(body, extra), "body: %q", truncateForTest(body))
	}
	custom := compileRedactPatterns([]string{"X-Session-Token"})
	for _, body := range bodies {
		require.Equal(t, redactReference(body, custom), redactWithSet(body, custom), "body: %q", truncateForTest(body))
	}
}

// A body whose keys are absent is the common case, and finding that out must
// not copy the body: the response of every result would otherwise be
// lowercased into a fresh allocation before the regexes were skipped.
func TestRedactPrefilterAllocatesNothingWithoutKeys(t *testing.T) {
	set := compileRedactPatterns(defaultRedactKeys)
	body := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + strings.Repeat("<div>Hello World</div>", 300)

	require.Equal(t, body, redactWithSet(body, set))

	allocs := testing.AllocsPerRun(50, func() {
		redactWithSet(body, set)
	})
	require.Zero(t, allocs)
}

// A body too large to keep for reuse is folded into a fresh buffer, and the
// pooled buffer must not be grown to hold it: one large response would
// otherwise pin its size for the rest of the scan.
func TestRedactPrefilterDoesNotKeepHugeBuffers(t *testing.T) {
	set := compileRedactPatterns(defaultRedactKeys)

	large := "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("Hello World ", (maxRedactScratchBytes/12)+16)
	require.Equal(t, redactReference(large, set), redactWithSet(large, set))

	small := "HTTP/1.1 200 OK\r\n\r\nHello World"
	require.Equal(t, redactReference(small, set), redactWithSet(small, set))

	bufPtr := redactScratchPool.Get().(*[]byte)
	defer redactScratchPool.Put(bufPtr)
	require.LessOrEqual(t, cap(*bufPtr), maxRedactScratchBytes)
}

// truncateForTest keeps a failure message readable when the body is large.
func truncateForTest(body string) string {
	if len(body) <= 120 {
		return body
	}
	return body[:120] + "..."
}

// The presence flags are taken from a stack array when the key count fits and
// allocated when it does not, so the boundary between the two must be exact:
// slicing the array one element past its length panics, and a writer carrying
// enough -redact keys to reach it would crash on the first result it wrote.
func TestRedactPrefilterHandlesKeyCountAtStackBoundary(t *testing.T) {
	body := "HTTP/1.1 200 OK\r\n\r\nHello World"

	for _, count := range []int{0, 1, 31, 32, 33, 64} {
		keys := make([]string, 0, count)
		for i := 0; i < count; i++ {
			keys = append(keys, "X-Custom-Key-"+strconv.Itoa(i))
		}
		set := compileRedactPatterns(keys)

		require.NotPanics(t, func() { redactWithSet(body, set) }, "key count %d", count)
		require.Equal(t, redactReference(body, set), redactWithSet(body, set), "key count %d", count)
	}

	// The last key in a set past the boundary still redacts: the flag for it
	// lives in the allocated slice, not in the array.
	keys := make([]string, 0, 33)
	for i := 0; i < 32; i++ {
		keys = append(keys, "X-Custom-Key-"+strconv.Itoa(i))
	}
	keys = append(keys, "X-Last-Key")
	set := compileRedactPatterns(keys)
	redacted := redactWithSet("HTTP/1.1 200 OK\r\nX-Last-Key: deadbeef\r\n\r\n", set)
	require.NotContains(t, redacted, "deadbeef")
	require.Contains(t, redacted, "***")
}
