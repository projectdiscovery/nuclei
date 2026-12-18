package stats

import (
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Bounded scheduler stress for counter creation: every iteration uses a fresh
// tracker, so the key is always seen for the first time while workers are
// released together. The assertion is exact, so a fixed build never retries or
// sleeps; an unfixed build drops increments on the racing first hits.
const (
	concurrentFirstHitWorkers    = 64
	concurrentFirstHitIterations = 200
)

// releaseTogether runs fn in n goroutines that all start on one signal.
func releaseTogether(n int, fn func()) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			<-start
			fn()
		}()
	}
	close(start)
	wg.Wait()
}

// requireMultipleP raises P above one so the racing window is reachable on
// small runners. It records the machine's real shape and does not claim that a
// single-P run cannot interleave: the scheduler may still preempt mid-window.
func requireMultipleP(t *testing.T) {
	t.Helper()
	t.Logf("scheduler shape: runtime.NumCPU=%d GOMAXPROCS=%d", runtime.NumCPU(), runtime.GOMAXPROCS(0))
	if runtime.GOMAXPROCS(0) < 2 {
		previous := runtime.GOMAXPROCS(4)
		t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	}
}

func TestTrackStatusCodeConcurrentFirstHit(t *testing.T) {
	requireMultipleP(t)

	for iteration := 0; iteration < concurrentFirstHitIterations; iteration++ {
		tracker := NewTracker()
		releaseTogether(concurrentFirstHitWorkers, func() { tracker.TrackStatusCode("200") })

		require.Equalf(t, concurrentFirstHitWorkers, tracker.GetStats().StatusCodeStats["200"],
			"iteration %d: concurrent first hits on status code 200 lost increments", iteration)
	}
}

func TestTrackErrorKindConcurrentFirstHit(t *testing.T) {
	requireMultipleP(t)

	for iteration := 0; iteration < concurrentFirstHitIterations; iteration++ {
		tracker := NewTracker()
		releaseTogether(concurrentFirstHitWorkers, func() { tracker.TrackErrorKind("timeout") })

		require.Equalf(t, concurrentFirstHitWorkers, tracker.GetStats().ErrorStats["timeout"],
			"iteration %d: concurrent first hits on error kind timeout lost increments", iteration)
	}
}

func TestTrackWAFDetectedConcurrentFirstHit(t *testing.T) {
	requireMultipleP(t)

	const workers = 16
	for iteration := 0; iteration < 20; iteration++ {
		tracker := NewTracker()
		releaseTogether(workers, func() { tracker.TrackWAFDetected("Attention Required! | Cloudflare") })

		// Read through the user-visible accessor, not the internal map: WAFStats
		// is keyed by detector name ("CloudFlare"), while wafDetected is keyed by
		// the detector id ("cloudflare").
		require.Equalf(t, workers, tracker.GetStats().WAFStats["CloudFlare"],
			"iteration %d: concurrent first WAF hits lost increments", iteration)
	}
}

func TestTrackStatusCodeConcurrentThenSequential(t *testing.T) {
	requireMultipleP(t)

	tracker := NewTracker()
	releaseTogether(concurrentFirstHitWorkers, func() { tracker.TrackStatusCode("200") })
	for range 5 {
		tracker.TrackStatusCode("200")
	}

	// Sequential updates must land on the counter that stayed in the map.
	require.Equal(t, concurrentFirstHitWorkers+5, tracker.GetStats().StatusCodeStats["200"])
}

func TestTrackStatusCodeConcurrentExistingKey(t *testing.T) {
	requireMultipleP(t)

	tracker := NewTracker()
	tracker.TrackStatusCode("200")
	releaseTogether(concurrentFirstHitWorkers, func() { tracker.TrackStatusCode("200") })

	require.Equal(t, concurrentFirstHitWorkers+1, tracker.GetStats().StatusCodeStats["200"])
}

func TestTrackStatusCodeConcurrentDistinctKeys(t *testing.T) {
	requireMultipleP(t)

	keys := []string{"200", "201", "204", "301", "302", "400", "401", "403", "404", "500"}
	tracker := NewTracker()

	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(len(keys))
	for _, key := range keys {
		go func() {
			defer wg.Done()
			<-start
			tracker.TrackStatusCode(key)
		}()
	}
	close(start)
	wg.Wait()

	stats := tracker.GetStats()
	total := 0
	for _, key := range keys {
		require.Equalf(t, 1, stats.StatusCodeStats[key], "status code %s counted wrong", key)
		total += stats.StatusCodeStats[key]
	}
	require.Equal(t, len(keys), total)
}

func TestTrackErrorKind(t *testing.T) {
	tracker := NewTracker()

	// Test single increment
	tracker.TrackErrorKind("timeout")
	if count, _ := tracker.errorCodes.Get("timeout"); count == nil || count.Load() != 1 {
		t.Errorf("expected error kind timeout count to be 1, got %v", count)
	}

	// Test multiple increments
	tracker.TrackErrorKind("timeout")
	if count, _ := tracker.errorCodes.Get("timeout"); count == nil || count.Load() != 2 {
		t.Errorf("expected error kind timeout count to be 2, got %v", count)
	}

	// Test different error kind
	tracker.TrackErrorKind("connection-refused")
	if count, _ := tracker.errorCodes.Get("connection-refused"); count == nil || count.Load() != 1 {
		t.Errorf("expected error kind connection-refused count to be 1, got %v", count)
	}
}

func TestTrackWaf_Detect(t *testing.T) {
	tracker := NewTracker()

	tracker.TrackWAFDetected("Attention Required! | Cloudflare")
	if count, _ := tracker.wafDetected.Get("cloudflare"); count == nil || count.Load() != 1 {
		t.Errorf("expected waf detected count to be 1, got %v", count)
	}
}

func TestTrackersShareDetectorButNotCounters(t *testing.T) {
	first := NewTracker()
	second := NewTracker()

	require.Same(t, first.wafDetector, second.wafDetector)

	first.TrackStatusCode("200")
	first.TrackErrorKind("timeout")
	first.TrackWAFDetected("Attention Required! | Cloudflare")

	require.Equal(t, 1, first.GetStats().StatusCodeStats["200"])
	require.Equal(t, 1, first.GetStats().ErrorStats["timeout"])
	require.Equal(t, 1, first.GetStats().WAFStats["CloudFlare"])
	require.Empty(t, second.GetStats().StatusCodeStats)
	require.Empty(t, second.GetStats().ErrorStats)
	require.Empty(t, second.GetStats().WAFStats)
}

func TestWAFMetricsAreExecutionLocal(t *testing.T) {
	first := NewTracker()
	second := NewTracker()
	response := "ordinary response with no WAF signature"

	first.TrackWAFDetected(response)

	metrics := first.GetWAFMetrics()
	require.Equal(t, uint64(1), metrics.Calls)
	require.Equal(t, uint64(len(response)), metrics.Bytes)
	require.Greater(t, metrics.PrefilterSkips, uint64(0))
	require.Greater(t, metrics.RegexEvaluations+metrics.PrefilterSkips, uint64(0))
	require.Zero(t, second.GetWAFMetrics().Calls)
}

func TestWAFMetricsAreConcurrencySafe(t *testing.T) {
	tracker := NewTracker()
	response := "ordinary response with no WAF signature"

	const calls = 32
	var wg sync.WaitGroup
	for range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tracker.TrackWAFDetected(response)
		}()
	}
	wg.Wait()

	metrics := tracker.GetWAFMetrics()
	require.Equal(t, uint64(calls), metrics.Calls)
	require.Equal(t, uint64(calls*len(response)), metrics.Bytes)
}

// The summary prints the same order for the same counters: ties are broken by
// key, so two runs that saw the same traffic print the same top status codes.
func TestGetTopNOrdersTiesByKey(t *testing.T) {
	counts := map[string]int{"500": 3, "200": 3, "404": 3, "301": 1}
	want := []kv{{Key: "200", Value: 3}, {Key: "404", Value: 3}, {Key: "500", Value: 3}, {Key: "301", Value: 1}}
	for i := 0; i < 100; i++ {
		require.Equal(t, want, getTopN(counts, 6), "iteration %d", i)
	}

	// the cut keeps the largest counters, and which of the tied ones survives
	// is decided by the same rule every time
	require.Equal(t, []kv{{Key: "200", Value: 3}, {Key: "404", Value: 3}}, getTopN(counts, 2))
}

// A tied WAF summary is ordered the same way, since it goes through the same
// ordering rather than the map.
func TestWAFSummaryOrderIsStable(t *testing.T) {
	detections := map[string]int{"cloudflare": 2, "akamai": 2, "imperva": 5}
	want := []kv{{Key: "imperva", Value: 5}, {Key: "akamai", Value: 2}, {Key: "cloudflare", Value: 2}}
	for i := 0; i < 100; i++ {
		require.Equal(t, want, getTopN(detections, len(detections)), "iteration %d", i)
	}
}

// The rendered summary prints the ordered counters, not the map: this is the
// path a user sees, so a return to ranging over the maps fails here.
func TestDisplayTopStatsPrintsInOrder(t *testing.T) {
	tracker := NewTracker()
	for _, code := range []string{"500", "500", "200", "200", "404"} {
		tracker.TrackStatusCode(code)
	}
	tracker.TrackErrorKind("b error")
	tracker.TrackErrorKind("a error")

	output := captureStdout(t, func() { tracker.DisplayTopStats(true) })

	for _, counter := range []string{" 200: 2", " 500: 2", " 404: 1", " a error: 1", " b error: 1"} {
		require.Contains(t, output, counter)
	}

	// 500 and 200 are tied at two; the key breaks the tie, so 200 comes first
	require.Less(t, strings.Index(output, " 200: 2"), strings.Index(output, " 500: 2"))
	require.Less(t, strings.Index(output, " 500: 2"), strings.Index(output, " 404: 1"))
	require.Less(t, strings.Index(output, " a error: 1"), strings.Index(output, " b error: 1"))
}

// captureStdout runs fn and returns everything it wrote to stdout.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	read, write, err := os.Pipe()
	require.NoError(t, err)
	original := os.Stdout
	os.Stdout = write
	defer func() { os.Stdout = original }()

	fn()
	require.NoError(t, write.Close())
	data, err := io.ReadAll(read)
	require.NoError(t, err)
	require.NoError(t, read.Close())
	return string(data)
}
