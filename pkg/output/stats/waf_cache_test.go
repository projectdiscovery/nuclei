package stats

import (
	"hash/maphash"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// blockedPage is the page a WAF answers with, padded to a realistic size.
func blockedPage(padding int) string {
	return "Attention Required! | Cloudflare" + strings.Repeat(" ", padding)
}

// A page a WAF answers every blocked request with is fingerprinted once: the
// second response is counted for the WAF without running the regexes again.
func TestTrackWAFDetectedFingerprintsAPageOnce(t *testing.T) {
	tracker := NewTracker()
	page := blockedPage(64 << 10)

	tracker.TrackWAFDetected(page)
	afterFirst := tracker.GetWAFMetrics()

	tracker.TrackWAFDetected(page)
	afterSecond := tracker.GetWAFMetrics()

	require.Equal(t, 2, tracker.GetStats().WAFStats["CloudFlare"], "each response still counts")
	require.Equal(t, afterFirst.RegexEvaluations, afterSecond.RegexEvaluations, "the page was not fingerprinted again")
	require.EqualValues(t, 1, afterSecond.CacheHits)
	require.EqualValues(t, 2, afterSecond.Calls, "both responses are still counted")
}

// Two bodies of the same length but different content get their own verdicts.
func TestTrackWAFDetectedDistinguishesPages(t *testing.T) {
	tracker := NewTracker()
	blocked := blockedPage(1024)
	ordinary := "ordinary response body" + strings.Repeat(" ", len(blocked)-len("ordinary response body"))

	tracker.TrackWAFDetected(blocked)
	tracker.TrackWAFDetected(ordinary)

	require.Equal(t, 1, tracker.GetStats().WAFStats["CloudFlare"])
	require.Zero(t, tracker.GetWAFMetrics().CacheHits, "a different body is fingerprinted on its own")
}

// A page that is not a WAF page is remembered as well, so the scan does not pay
// for fingerprinting the same ordinary page again either.
func TestTrackWAFDetectedRemembersOrdinaryPages(t *testing.T) {
	tracker := NewTracker()
	page := "ordinary response body" + strings.Repeat(" ", 512)

	tracker.TrackWAFDetected(page)
	tracker.TrackWAFDetected(page)

	require.Empty(t, tracker.GetStats().WAFStats)
	require.EqualValues(t, 1, tracker.GetWAFMetrics().CacheHits)
}

// The cache stays bounded: more distinct pages than it holds are evicted oldest
// first, and the pages it still holds are answered from the cache.
func TestWAFCacheStaysBounded(t *testing.T) {
	tracker := NewTracker()
	for i := 0; i < wafCacheSize+50; i++ {
		tracker.TrackWAFDetected("page-" + strings.Repeat("x", i%17) + "-" + strconv.Itoa(i))
	}

	tracker.wafCache.mu.Lock()
	entries := len(tracker.wafCache.entries)
	tracker.wafCache.mu.Unlock()
	require.LessOrEqual(t, entries, wafCacheSize)

	// A page reported twice in a row is a hit, whatever the cache has evicted.
	page := blockedPage(32)
	tracker.TrackWAFDetected(page)
	hitsBefore := tracker.GetWAFMetrics().CacheHits
	tracker.TrackWAFDetected(page)
	require.Equal(t, hitsBefore+1, tracker.GetWAFMetrics().CacheHits)
}

// BenchmarkTrackWAFDetectedIdenticalBody repeats one byte-identical string,
// which is not what a scan sees: a real block page carries a per-request date,
// request id and cookie. It is kept because it is the cheapest case for the
// cache, not because it is the realistic one.
func BenchmarkTrackWAFDetectedIdenticalBody(b *testing.B) {
	page := blockedPage(64 << 10)
	tracker := NewTracker()
	tracker.TrackWAFDetected(page)
	b.SetBytes(int64(len(page)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tracker.TrackWAFDetected(page)
	}
}

// wafResponse builds the raw response a WAF sends for a blocked request: a
// status line, headers the server sets per request, a stable body.
func wafResponse(requestID, date, ray string, bodyPadding int) string {
	return "HTTP/1.1 403 Forbidden\r\n" +
		"Date: " + date + "\r\n" +
		"Content-Type: text/html; charset=UTF-8\r\n" +
		"Set-Cookie: __cf_bm=" + requestID + "; path=/; expires=" + date + "\r\n" +
		"cf-ray: " + ray + "-AMS\r\n" +
		"X-Request-Id: " + requestID + "\r\n" +
		"Server: cloudflare\r\n" +
		"Content-Length: " + strconv.Itoa(len(blockedPage(bodyPadding))) + "\r\n" +
		"\r\n" +
		blockedPage(bodyPadding)
}

// A real block page carries a per-request date, request id, ray id and cookie,
// so keying on the whole response missed on every request. The page is
// recognised now, and the per-request headers are what the key drops.
func TestTrackWAFDetectedHitsOnRealBlockPages(t *testing.T) {
	tracker := NewTracker()

	const requests = 200
	for i := 0; i < requests; i++ {
		response := wafResponse(
			"req-"+strconv.Itoa(i),
			"Mon, 14 Dec 2026 00:"+strconv.Itoa(i%60)+":00 GMT",
			"8f"+strconv.Itoa(i)+"a1",
			1024,
		)
		tracker.TrackWAFDetected(response)
	}

	metrics := tracker.GetWAFMetrics()
	require.Equal(t, requests, tracker.GetStats().WAFStats["CloudFlare"], "every blocked request still counts")
	require.EqualValues(t, requests-1, metrics.CacheHits, "every response after the first is answered from the page")

	// The body is analysed once. The key's own detector run over the volatile
	// header lines happens on every response and is counted now, so the total is
	// compared against what a body pass per response would cost.
	one := NewTracker()
	one.TrackWAFDetected(wafResponse("req-0", "Mon, 14 Dec 2026 00:00:00 GMT", "8f0a1", 1024))
	perResponse := one.GetWAFMetrics().RegexEvaluations
	require.Less(t, metrics.RegexEvaluations, perResponse*uint64(requests),
		"the body pass ran once, not once per request")
}

// A page whose body differs is not mistaken for the cached one, even when the
// headers match and the length is the same.
func TestTrackWAFDetectedMissesOnDifferentBodies(t *testing.T) {
	tracker := NewTracker()
	first := wafResponse("req-1", "Mon, 14 Dec 2026 00:00:00 GMT", "8f1a1", 1024)
	other := strings.Replace(first, "Attention Required! | Cloudflare", "Access denied by policy", 1)

	tracker.TrackWAFDetected(first)
	tracker.TrackWAFDetected(other)

	require.Zero(t, tracker.GetWAFMetrics().CacheHits, "a different body is fingerprinted on its own")
}

// BenchmarkWAFCacheKey measures the key of a 64 KB response: the header lines
// that say something about the page and the whole body. A miss pays for hashing
// the body, so the number is the cost of one body hash at this size.
func BenchmarkWAFCacheKey(b *testing.B) {
	response := wafResponse("req-1", "Mon, 14 Dec 2026 00:00:00 GMT", "8f1a1", 64<<10)
	cache := newWAFCache()
	b.SetBytes(int64(len(response)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _, _ = cache.key(response, nil, nil)
	}
}

// BenchmarkWAFCacheKeyWholeResponse is what the first version of this cache
// hashed: the entire response, headers and all.
func BenchmarkWAFCacheKeyWholeResponse(b *testing.B) {
	response := wafResponse("req-1", "Mon, 14 Dec 2026 00:00:00 GMT", "8f1a1", 64<<10)
	var hash maphash.Hash
	hash.SetSeed(maphash.MakeSeed())
	b.SetBytes(int64(len(response)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hash.Reset()
		_, _ = hash.WriteString(response)
		_ = hash.Sum64()
	}
}

// BenchmarkWAFDetectRealBlockPage is the pass the cache skips: the whole
// response through the WAF detector, which is what a scan paid per request
// before the cache recognised the page.
func BenchmarkWAFDetectRealBlockPage(b *testing.B) {
	response := wafResponse("req-1", "Mon, 14 Dec 2026 00:00:00 GMT", "8f1a1", 64<<10)
	tracker := NewTracker()
	b.SetBytes(int64(len(response)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = tracker.wafDetector.DetectWAFWithStats(response)
	}
}

// BenchmarkTrackWAFDetectedRepeatedPage is the scan-shaped case: 200 responses
// of one block page whose per-request headers differ, reported through the
// tracker. With the cache, one of them pays for the detector.
func BenchmarkTrackWAFDetectedRepeatedPage(b *testing.B) {
	responses := make([]string, 200)
	for i := range responses {
		responses[i] = wafResponse("req-"+strconv.Itoa(i), "Mon, 14 Dec 2026 00:00:00 GMT", "8f"+strconv.Itoa(i)+"a1", 8<<10)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tracker := NewTracker()
		for _, response := range responses {
			tracker.TrackWAFDetected(response)
		}
	}
}

// BenchmarkWAFDetectRepeatedPageNoCache is the same 200 responses with the
// cache taken out of the picture: every one of them runs the detector, which is
// what a scan did when the key was the whole response and no page ever hit.
func BenchmarkWAFDetectRepeatedPageNoCache(b *testing.B) {
	responses := make([]string, 200)
	for i := range responses {
		responses[i] = wafResponse("req-"+strconv.Itoa(i), "Mon, 14 Dec 2026 00:00:00 GMT", "8f"+strconv.Itoa(i)+"a1", 8<<10)
	}
	tracker := NewTracker()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, response := range responses {
			_, _, _ = tracker.wafDetector.DetectWAFWithStats(response)
		}
	}
}

// A WAF can name itself in a cookie, so two responses that differ only in the
// cookie name are different pages: the cookie's value is per request, its name
// is not.
func TestTrackWAFDetectedKeepsTheSignatureBearingCookie(t *testing.T) {
	tracker := NewTracker()
	crawlProtect := wafResponse("req-1", "Mon, 14 Dec 2026 00:00:00 GMT", "8f1a1", 1024)
	crawlProtect = strings.Replace(crawlProtect, "__cf_bm=req-1", "crawlprotecttag=req-1", 1)

	tracker.TrackWAFDetected(wafResponse("req-1", "Mon, 14 Dec 2026 00:00:00 GMT", "8f1a1", 1024))
	tracker.TrackWAFDetected(crawlProtect)

	require.Zero(t, tracker.GetWAFMetrics().CacheHits, "a different cookie name is a different page")
}

// Two bodies that differ only in the middle are different pages, however large
// they are: the key covers the whole body, not a sample of it.
func TestTrackWAFDetectedKeepsBodiesThatDifferInTheMiddle(t *testing.T) {
	tracker := NewTracker()
	header := "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n\r\n"
	plain := header + strings.Repeat(" ", 4096) + strings.Repeat(" ", 4096)
	withSignature := header + strings.Repeat(" ", 4096) + "Attention Required! | Cloudflare" + strings.Repeat(" ", 4096-len("Attention Required! | Cloudflare"))

	require.Equal(t, len(plain), len(withSignature), "the two bodies are the same length")
	tracker.TrackWAFDetected(plain)
	tracker.TrackWAFDetected(withSignature)

	require.Zero(t, tracker.GetWAFMetrics().CacheHits, "a body that differs in the middle is not the same page")
}

// plainResponse is a response whose body names no WAF, so the only thing that
// can make it a detection is one of its header lines.
func plainResponse(headers ...string) string {
	body := "ordinary response body" + strings.Repeat(" ", 512)
	return "HTTP/1.1 200 OK\r\n" +
		strings.Join(headers, "\r\n") + "\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

// A per-request header the detector matches has to stay in the key: a WAF can
// name itself in a request id, and an ordinary response must not lend its cached
// negative verdict to the one that names it.
func TestWAFCacheKeepsAVolatileHeaderThatNamesAWAF(t *testing.T) {
	tracker := NewTracker()
	tracker.TrackWAFDetected(plainResponse("Date: Mon, 14 Dec 2026 00:00:00 GMT", "X-Request-Id: ordinary"))
	tracker.TrackWAFDetected(plainResponse("Date: Mon, 14 Dec 2026 00:00:00 GMT", "X-Request-Id: yunsuo_session"))

	require.Equal(t, 1, tracker.GetStats().WAFStats["Yunsuo"], "the response whose request id names the WAF is counted")
	require.Zero(t, tracker.GetWAFMetrics().CacheHits, "it did not reuse the ordinary response's verdict")
}

// The same for a cookie value: the detector matches cookie values too, so a
// cookie the detector does not match is per-request and a cookie it does match
// identifies the page.
func TestWAFCacheKeepsACookieValueThatNamesAWAF(t *testing.T) {
	tracker := NewTracker()
	tracker.TrackWAFDetected(plainResponse("Set-Cookie: session=ordinary; path=/"))
	tracker.TrackWAFDetected(plainResponse("Set-Cookie: session=yunsuo_session; path=/"))

	require.Equal(t, 1, tracker.GetStats().WAFStats["Yunsuo"], "the response whose cookie names the WAF is counted")
	require.Zero(t, tracker.GetWAFMetrics().CacheHits, "it did not reuse the ordinary response's verdict")
}

// A per-request value that names no WAF is still dropped, so a page keeps
// hitting when only that value changes.
func TestWAFCacheStillHitsWhenOnlyAPerRequestValueChanges(t *testing.T) {
	tracker := NewTracker()
	tracker.TrackWAFDetected(plainResponse("X-Request-Id: req-1", "Set-Cookie: __cf_bm=abc; path=/"))
	tracker.TrackWAFDetected(plainResponse("X-Request-Id: req-2", "Set-Cookie: __cf_bm=def; path=/"))

	require.Empty(t, tracker.GetStats().WAFStats)
	require.EqualValues(t, 1, tracker.GetWAFMetrics().CacheHits, "the second response reused the first one's verdict")
}

// The cache key asks the detector about every volatile header line before it
// drops one, and that run is analysis work on every response. It is counted now:
// asking about one line moves the counters, which they did not before.
func TestTheCacheKeysHeaderLineWorkIsCounted(t *testing.T) {
	tracker := NewTracker()
	before := tracker.GetWAFMetrics()

	_, matched := tracker.namesAWAF("X-Request-Id: yunsuo_session", nil)

	after := tracker.GetWAFMetrics()
	require.True(t, matched, "the detector names a WAF in this header value")
	require.Greater(t, after.RegexEvaluations, before.RegexEvaluations,
		"the regex work the cache key does on a header line is counted")

	// A line that matches nothing still costs the prefilters that reject it, and
	// they are counted on their own: this input moves the skip counter with no
	// match to move the regex counter alongside it.
	skipsBefore := after.PrefilterSkips
	_, matched = tracker.namesAWAF("X-Request-Id: 8f1a1c2d", nil)
	require.False(t, matched, "this header value names no WAF")
	require.Greater(t, tracker.GetWAFMetrics().PrefilterSkips, skipsBefore,
		"a prefilter skip the cache key causes is counted too")
}

// A signature can span a header line and the body: ExpressionEngine matches the
// cookie name "exp_last_" and "Invalid URI" in the body, and neither part names
// the WAF on its own. The cache cannot prove that two responses like that share
// a verdict, so it reuses none for them, and every response is counted as the
// detector counts it, whichever order they arrive in.
func TestWAFCacheDoesNotReuseAVerdictAcrossASpanningSignature(t *testing.T) {
	page := func(cookie string) string {
		body := "Invalid URI"
		return "HTTP/1.1 403 Forbidden\r\n" +
			"Set-Cookie: " + cookie + "\r\n" +
			"Content-Type: text/html\r\n" +
			"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	}
	named, plain := page("exp_last_visit=1"), page("session=1")

	orders := []struct {
		name  string
		pages []string
	}{
		{"the signature-bearing page first", []string{named, plain}},
		{"the plain page first", []string{plain, named}},
	}

	for _, order := range orders {
		t.Run(order.name, func(t *testing.T) {
			tracker := NewTracker()
			want := 0
			for _, response := range order.pages {
				tracker.TrackWAFDetected(response)
				if _, matched, _ := tracker.wafDetector.DetectWAFWithStats(response); matched {
					want++
				}
			}

			counted := 0
			for _, n := range tracker.GetStats().WAFStats {
				counted += n
			}
			require.Equal(t, want, counted, "each response is counted as the detector counts it")
			require.Equal(t, 1, tracker.GetStats().WAFStats["ExpressionEngine"],
				"only the page whose cookie names ExpressionEngine is counted as one")
			require.Zero(t, tracker.GetWAFMetrics().CacheHits,
				"no verdict is reused for a response whose dropped lines carry a signature literal")
		})
	}
}

// The same holds for a signature whose two parts are not both strong literals:
// Squarespace needs " @" and "BRICK-50", and the "@" is what a per-request
// header can hold while the body holds the rest. A line that supplies the part
// the body lacks decides the verdict, so no verdict is reused for it.
func TestWAFCacheDoesNotReuseAVerdictAcrossASquarespaceSignature(t *testing.T) {
	page := func(requestID string) string {
		return "HTTP/1.1 200 OK\r\nX-Request-Id: " + requestID + "\r\n\r\nBRICK-50"
	}
	named, plain := page("@ "), page("id")

	orders := []struct {
		name  string
		pages []string
	}{
		{"the signature-bearing page first", []string{named, plain}},
		{"the plain page first", []string{plain, named}},
	}

	for _, order := range orders {
		t.Run(order.name, func(t *testing.T) {
			tracker := NewTracker()
			want := 0
			for _, response := range order.pages {
				tracker.TrackWAFDetected(response)
				if _, matched, _ := tracker.wafDetector.DetectWAFWithStats(response); matched {
					want++
				}
			}

			counted := 0
			for _, n := range tracker.GetStats().WAFStats {
				counted += n
			}
			require.Equal(t, want, counted, "each response is counted as the detector counts it")
			require.Equal(t, 1, tracker.GetStats().WAFStats["Squarespace"],
				"only the response whose request id carries the @ is counted as Squarespace")
			require.Zero(t, tracker.GetWAFMetrics().CacheHits,
				"no verdict is reused when a dropped line supplies part of a signature")
		})
	}
}

// A body can hold every part of a signature and still not match it, because the
// parts are in the wrong order: Squarespace needs " @ " before "BRICK-50", and
// "BRICK-50 @ " has both the other way round. The header's " @" is then the
// difference between the two responses, so a verdict is reused for such a body
// only when the body alone decides it.
func TestWAFCacheDoesNotReuseAVerdictForABodyWithThePartsInTheWrongOrder(t *testing.T) {
	page := func(requestID string) string {
		return "HTTP/1.1 200 OK\r\nX-Request-Id: " + requestID + "\r\n\r\nBRICK-50 @ "
	}
	named, plain := page("@ "), page("id")

	orders := []struct {
		name  string
		pages []string
	}{
		{"the signature-bearing page first", []string{named, plain}},
		{"the plain page first", []string{plain, named}},
	}

	for _, order := range orders {
		t.Run(order.name, func(t *testing.T) {
			tracker := NewTracker()
			want := 0
			for _, response := range order.pages {
				tracker.TrackWAFDetected(response)
				if _, matched, _ := tracker.wafDetector.DetectWAFWithStats(response); matched {
					want++
				}
			}

			counted := 0
			for _, n := range tracker.GetStats().WAFStats {
				counted += n
			}
			require.Equal(t, want, counted, "each response is counted as the detector counts it")
			require.Equal(t, 1, tracker.GetStats().WAFStats["Squarespace"],
				"only the response whose request id carries the @ before BRICK-50 is counted")
			require.Zero(t, tracker.GetWAFMetrics().CacheHits,
				"no verdict is reused for a body whose parts are in the wrong order")
		})
	}
}
