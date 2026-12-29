package http

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/stretchr/testify/require"
)

// dslMapResponse is a response with the header shape a real server sends.
func dslMapResponse() *http.Response {
	header := http.Header{
		"Content-Type":                []string{"text/html; charset=utf-8"},
		"Content-Length":              []string{"10240"},
		"Server":                      []string{"nginx/1.24.0"},
		"Date":                        []string{"Sun, 13 Dec 2026 10:00:00 GMT"},
		"Last-Modified":               []string{"Sat, 12 Dec 2026 10:00:00 GMT"},
		"Etag":                        []string{`"abc123"`},
		"Cache-Control":               []string{"no-cache, no-store, must-revalidate"},
		"Strict-Transport-Security":   []string{"max-age=31536000; includeSubDomains"},
		"X-Frame-Options":             []string{"SAMEORIGIN"},
		"X-Content-Type-Options":      []string{"nosniff"},
		"Referrer-Policy":             []string{"strict-origin-when-cross-origin"},
		"Content-Security-Policy":     []string{"default-src 'self'"},
		"Vary":                        []string{"Accept-Encoding"},
		"Connection":                  []string{"keep-alive"},
		"Set-Cookie":                  []string{"sid=abc; Path=/; HttpOnly"},
		"Permissions-Policy":          []string{"geolocation=()"},
		"Cross-Origin-Opener-Policy":  []string{"same-origin"},
		"Access-Control-Allow-Origin": []string{"*"},
	}
	return &http.Response{
		StatusCode:    200,
		Header:        header,
		ContentLength: 10240,
		Body:          http.NoBody,
	}
}

// TestResponseToDSLMapAllocatesLittle covers the cost of building one
// response's DSL map: the name of every header and cookie was lowercased and
// rewritten per response, two allocations each, for a set of names that repeats
// across a scan.
func TestResponseToDSLMapAllocatesLittle(t *testing.T) {
	request := &Request{options: &protocols.ExecutorOptions{}}
	body := strings.Repeat("a", 10<<10)
	resp := dslMapResponse()
	headers := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
	rawResp := headers + body

	// one call first, so the map and the cache are warm
	request.responseToDSLMap(resp, "https://example.com", "https://example.com", "GET / HTTP/1.1", rawResp, body, headers, time.Millisecond, nil)

	allocs := testing.AllocsPerRun(100, func() {
		request.responseToDSLMap(resp, "https://example.com", "https://example.com", "GET / HTTP/1.1", rawResp, body, headers, time.Millisecond, nil)
	})
	require.LessOrEqual(t, allocs, float64(50),
		"building one response's DSL map took %v allocations: the header and cookie names are rebuilt per response", allocs)
}

// TestDSLMapHeaderNames covers the names the DSL map uses, which the cache must
// not change: lowercased, dashes as underscores, repeated headers joined.
func TestDSLMapHeaderNames(t *testing.T) {
	request := &Request{options: &protocols.ExecutorOptions{}}
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"X-Custom-Header":        []string{"one"},
			"Cache-Control":          []string{"no-cache", "no-store"},
			"Set-Cookie":             []string{"SID=abc; Path=/", "csrf-token=xyz; Path=/"},
			"X-Content-Type-Options": []string{"nosniff"},
		},
		Body: http.NoBody,
	}

	first := request.responseToDSLMap(resp, "https://example.com", "https://example.com", "GET / HTTP/1.1", "", "", "", time.Millisecond, nil)
	// a second call reads the names from the cache
	second := request.responseToDSLMap(resp, "https://example.com", "https://example.com", "GET / HTTP/1.1", "", "", "", time.Millisecond, nil)

	for _, data := range []map[string]interface{}{first, second} {
		require.Equal(t, "one", data["x_custom_header"])
		require.Equal(t, "no-cache no-store", data["cache_control"])
		require.Equal(t, "nosniff", data["x_content_type_options"])
		require.Equal(t, "abc", data["sid"], "a cookie name is lowercased")
		require.Equal(t, "xyz", data["csrf-token"], "a cookie name keeps its dashes")
		require.NotContains(t, data, "csrf_token", "a cookie name is not rewritten like a header name")
	}
}

// TestDSLHeaderNameCacheKeepsOnlyShortNames covers the cache bound: the
// transport accepts a header name of several megabytes, and a cached key would
// hold it for the life of the process.
func TestDSLHeaderNameCacheKeepsOnlyShortNames(t *testing.T) {
	long := strings.Repeat("a", dslHeaderNameMaxLen+1)
	require.Equal(t, long, dslHeaderName(long))
	_, cached := dslHeaderNames.Load(long)
	require.False(t, cached, "a long header name is normalised but not cached")

	short := "X-Short-Name"
	require.Equal(t, "x_short_name", dslHeaderName(short))
	cachedValue, cached := dslHeaderNames.Load(short)
	require.True(t, cached, "a short header name is cached")
	require.Equal(t, "x_short_name", cachedValue)
}

func BenchmarkResponseToDSLMap(b *testing.B) {
	request := &Request{options: &protocols.ExecutorOptions{}}
	body := strings.Repeat("a", 10<<10)
	resp := dslMapResponse()
	headers := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
	rawResp := headers + body
	b.ReportAllocs()
	for b.Loop() {
		request.responseToDSLMap(resp, "https://example.com", "https://example.com", "GET / HTTP/1.1", rawResp, body, headers, 10*time.Millisecond, nil)
	}
}

// TestDSLHeaderNameCacheStaysAtItsCapUnderConcurrentMisses covers the admission
// path: with the cache one entry short of its cap, concurrent misses for
// distinct names must not all pass the capacity check. The check and the store
// are one step, so exactly one of them is admitted.
func TestDSLHeaderNameCacheStaysAtItsCapUnderConcurrentMisses(t *testing.T) {
	clearHeaderNameCache := func() {
		dslHeaderNames.Range(func(key, _ any) bool {
			dslHeaderNames.Delete(key)
			return true
		})
		dslHeaderNamesCount.Store(0)
	}
	clearHeaderNameCache()
	t.Cleanup(clearHeaderNameCache)

	for i := 0; i < dslHeaderNamesMax-1; i++ {
		dslHeaderName(fmt.Sprintf("X-Fill-%d", i))
	}
	require.Equal(t, int64(dslHeaderNamesMax-1), dslHeaderNamesCount.Load())

	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := 0; worker < 64; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			dslHeaderName(fmt.Sprintf("X-Race-%d", worker))
		}(worker)
	}
	close(start)
	wg.Wait()

	require.Equal(t, int64(dslHeaderNamesMax), dslHeaderNamesCount.Load(),
		"concurrent misses past a check taken one entry below the cap were all admitted")
}
