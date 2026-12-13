package stats

import (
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
		tracker.TrackWAFDetected("page-" + strings.Repeat("x", i%17) + "-" + itoa(i))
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

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}

func BenchmarkTrackWAFDetectedRepeatedPage(b *testing.B) {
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
