// Package stats provides a stats tracker for tracking Status Codes,
// Errors & WAF detection events.
//
// It is wrapped and called by output.Writer interface.
package stats

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/nuclei/v3/pkg/output/stats/waf"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

var sharedWafDetector = sync.OnceValue(waf.NewWafDetector)

// Tracker is a stats tracker instance for nuclei scans
type Tracker struct {
	// counters for various stats
	statusCodes *mapsutil.SyncLockMap[string, *atomic.Int32]
	errorCodes  *mapsutil.SyncLockMap[string, *atomic.Int32]
	wafDetected *mapsutil.SyncLockMap[string, *atomic.Int32]
	wafCalls    atomic.Uint64
	wafBytes    atomic.Uint64
	wafRegexes  atomic.Uint64
	wafSkips    atomic.Uint64
	wafDuration atomic.Uint64
	wafHits     atomic.Uint64

	// wafCache remembers the fingerprint of recent response bodies. A WAF
	// answers every blocked request with the same page, and fingerprinting that
	// page again for every request repeated the whole regex pass for a result
	// already known.
	wafCache *wafCache

	// counterMu serializes get-or-create of the counters above. Each map is
	// concurrency safe on its own, but the read-then-write pair across a map
	// is not: when two goroutines race on the first hit for the same key they
	// each install their own counter, the later Set discards the earlier one,
	// and every increment already made on the discarded counter is lost.
	counterMu sync.Mutex

	// internal stuff
	wafDetector *waf.WafDetector
}

// NewTracker creates a new Tracker instance.
func NewTracker() *Tracker {
	return &Tracker{
		statusCodes: mapsutil.NewSyncLockMap[string, *atomic.Int32](),
		errorCodes:  mapsutil.NewSyncLockMap[string, *atomic.Int32](),
		wafDetected: mapsutil.NewSyncLockMap[string, *atomic.Int32](),
		wafDetector: sharedWafDetector(),
		wafCache:    newWAFCache(),
	}
}

// TrackStatusCode tracks the status code of a request
func (t *Tracker) TrackStatusCode(statusCode string) {
	t.incrementCounter(t.statusCodes, statusCode)
}

// TrackErrorKind tracks the error kind of a request
func (t *Tracker) TrackErrorKind(errKind string) {
	t.incrementCounter(t.errorCodes, errKind)
}

// namesAWAF reports whether the WAF detector matches a header line on its own,
// and whether the line completes a signature the body does not. The key needs
// both before it drops that line: a line the detector does not match alone can
// still be the part that decides the verdict. The detector's work on the line is
// counted like any other, since the key runs it on every response.
func (t *Tracker) namesAWAF(line string, bodyLiterals []string) (complete bool, matched bool) {
	_, matched, stats := t.wafDetector.DetectWAFWithStats(line)
	t.wafRegexes.Add(uint64(stats.RegexEvaluations))
	t.wafSkips.Add(uint64(stats.PrefilterSkips))
	if matched {
		return false, true
	}
	return t.wafDetector.LineCompletesSignature(line, bodyLiterals), false
}

// TrackWAFDetected tracks the waf detected of a request
//
// First it detects if a waf is running and if so, it increments
// the counter for the waf.
func (t *Tracker) TrackWAFDetected(httpResponse string) {
	// The timer starts before the key is computed: fingerprinting the response
	// runs the detector over its volatile header lines, and that is analysis
	// time the metrics were leaving out.
	started := time.Now()
	key, bodyLength, reusable, orderSensitive, body := t.wafCache.key(httpResponse, t.namesAWAF, t.wafDetector)
	if entry, ok := t.wafCache.get(key, bodyLength); ok && reusable && (!orderSensitive || entry.bodyFound) {
		t.wafCalls.Add(1)
		t.wafBytes.Add(uint64(len(httpResponse)))
		t.wafHits.Add(1)
		t.wafDuration.Add(uint64(time.Since(started)))
		if entry.found {
			t.incrementCounter(t.wafDetected, entry.id)
		}
		return
	}

	id, ok, detectionStats := t.wafDetector.DetectWAFWithStats(httpResponse)
	t.wafCalls.Add(1)
	t.wafBytes.Add(uint64(len(httpResponse)))
	t.wafRegexes.Add(uint64(detectionStats.RegexEvaluations))
	t.wafSkips.Add(uint64(detectionStats.PrefilterSkips))
	t.wafDuration.Add(uint64(time.Since(started)))
	if reusable {
		bodyFound := false
		if orderSensitive {
			// Once per page: does the body decide the verdict by itself? If it
			// does, every response with this body gets that verdict whatever its
			// per-request headers hold, and the page keeps hitting.
			var bodyStats waf.DetectionStats
			_, bodyFound, bodyStats = t.wafDetector.DetectWAFWithStats(body)
			t.wafRegexes.Add(uint64(bodyStats.RegexEvaluations))
			t.wafSkips.Add(uint64(bodyStats.PrefilterSkips))
		}
		t.wafCache.put(key, wafCacheEntry{bodyLength: bodyLength, id: id, found: ok, bodyFound: bodyFound})
	}
	if !ok {
		return
	}

	t.incrementCounter(t.wafDetected, id)
}

// wafCacheSize bounds how many response fingerprints a tracker remembers.
//
// The default scan strategy runs one template over every target before the next
// template starts, so a host is answered again only after a full pass over the
// target list: a cache smaller than the list evicts a host's page before that
// host is seen again and it hits nothing. There is one of these per scan
// (internal/runner creates a single tracker), and a full 4096-entry cache with
// a distinct id string per entry measures about 480 KB, so the size buys hits
// on lists of that length for under half a megabyte. A miss only costs one
// detector pass; it never reports a wrong answer.
const wafCacheSize = 4096

// wafCacheEntry is the verdict for one response.
type wafCacheEntry struct {
	// bodyLength is the length of the body the key was taken from. The headers
	// are not part of it because they carry per-request values, so the length
	// that guards against a hash collision has to come from the body too.
	bodyLength int
	id         string
	found      bool
	// bodyFound is set when the body on its own already names a WAF. A body that
	// holds every part of a signature without matching it can match once a
	// per-request header supplies the part in the right order, so a cached
	// verdict is reused for such a body only when the body decides it alone.
	bodyFound bool
}

// wafCache remembers the verdict for recent responses, keyed by what identifies
// a WAF's answer rather than by the response as it arrived.
type wafCache struct {
	seed    maphash.Seed
	mu      sync.Mutex
	entries map[uint64]wafCacheEntry
	order   []uint64
	next    int
}

func newWAFCache() *wafCache {
	return &wafCache{
		seed:    maphash.MakeSeed(),
		entries: make(map[uint64]wafCacheEntry, wafCacheSize),
		order:   make([]uint64, wafCacheSize),
	}
}

// header lines a server sets per response, which usually say nothing about the
// page: a key that hashed them would miss on every request. One is still hashed
// when the detector matches it, because a WAF can name itself in a value such as
// "yunsuo_session", and a page that only differs there is a different verdict.
// Compared lowercase.
var wafVolatileHeaders = []string{
	"date",
	"expires",
	"age",
	"last-modified",
	"etag",
	"x-request-id",
	"x-correlation-id",
	"x-amzn-requestid",
	"x-amz-cf-id",
	"cf-ray",
	"report-to",
	"nel",
}

// namesAWAF reports whether the WAF detector matches a line on its own. The key
// uses it to decide whether a per-request header can be dropped, since anything
// the detector reads has to stay in the key.
type namesAWAF func(line string, bodyLiterals []string) (completes bool, matched bool)

// key fingerprints a response by its header lines with the per-request ones
// dropped, its body, and the body's length. Hashing the whole response is what
// made a real block page miss: the headers differ on every request, so the page
// a scan sees a thousand times was fingerprinted a thousand times. The header
// pass is what keeps a real page hitting, so the body is hashed only on a miss,
// and it is hashed whole rather than sampled: a signature can sit anywhere, and
// a page that differs only in the middle is a different verdict.
func (c *wafCache) key(response string, namesWAF namesAWAF, detector *waf.WafDetector) (key uint64, bodyLength int, reusable, orderSensitive bool, body string) {
	headers, body := splitWAFResponse(response)

	var hash maphash.Hash
	hash.SetSeed(c.seed)
	reusable = true
	var bodyLiterals []string
	if namesWAF != nil {
		// What the body already supplies, once per response: a dropped line can
		// only change a verdict by supplying something this set lacks. A body
		// that holds every part of some signature may still not match it, if the
		// parts are in the wrong order, so that case is marked as well.
		bodyLiterals = detector.SignatureLiterals(body)
		orderSensitive = detector.CompletesAClause(bodyLiterals)
	}
	for len(headers) > 0 {
		line := headers
		if idx := strings.IndexByte(headers, '\n'); idx >= 0 {
			line, headers = headers[:idx], headers[idx+1:]
		} else {
			headers = ""
		}
		if wafVolatileHeader(line) || setCookieHeader(line) {
			// A per-request value the detector does not match says nothing
			// about the page, so it is dropped and the page keeps hitting: a
			// real block page carries a date, a request id and a cookie on
			// every response. One it does match stays whole, because a WAF can
			// name itself in a cookie value (yunsuo_session) or a header value,
			// and dropping it would let two responses with different verdicts
			// share a key.
			if namesWAF != nil {
				completes, matched := namesWAF(line, bodyLiterals)
				if !matched {
					if completes {
						// The line names no WAF on its own, but it supplies the
						// part of a signature the body does not, so two such
						// responses need not share a verdict. Nothing in the key
						// can prove they do, so this response reuses none.
						reusable = false
					}
					continue
				}
			} else {
				continue
			}
		}
		_, _ = hash.WriteString(line)
		_, _ = hash.WriteString("\n")
	}

	// The whole body, not a sample of it: a signature can sit anywhere, and a
	// page that differs only in the middle is a different verdict. The header
	// pass above is what keeps a real page hitting, so a miss is rare and pays
	// for its own body once.
	_, _ = hash.WriteString(body)
	var length [8]byte
	binary.LittleEndian.PutUint64(length[:], uint64(len(body)))
	_, _ = hash.Write(length[:])
	return hash.Sum64(), len(body), reusable, orderSensitive, body
}

// splitWAFResponse returns the header block and the body of a raw HTTP
// response, or the whole string as the body when there is no header block.
func splitWAFResponse(response string) (string, string) {
	if idx := strings.Index(response, "\r\n\r\n"); idx >= 0 {
		return response[:idx], response[idx+4:]
	}
	if idx := strings.Index(response, "\n\n"); idx >= 0 {
		return response[:idx], response[idx+2:]
	}
	return "", response
}

// setCookieHeader reports whether a header line is a Set-Cookie, whose value is
// per-request but can also name a WAF.
func setCookieHeader(line string) bool {
	colon := strings.IndexByte(line, ':')
	if colon < 0 {
		return false
	}

	return strings.EqualFold(strings.TrimSpace(line[:colon]), "set-cookie")
}

// wafVolatileHeader reports whether a header line carries a per-request value.
func wafVolatileHeader(line string) bool {
	colon := strings.IndexByte(line, ':')
	if colon < 0 {
		return false
	}
	name := strings.TrimSpace(line[:colon])
	for _, volatile := range wafVolatileHeaders {
		if strings.EqualFold(name, volatile) {
			return true
		}
	}
	return false
}

// get returns the verdict for a body with this key and length.
func (c *wafCache) get(key uint64, length int) (wafCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || entry.bodyLength != length {
		return wafCacheEntry{}, false
	}
	return entry, true
}

// put records a verdict, dropping the oldest entry when the cache is full.
func (c *wafCache) put(key uint64, entry wafCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; exists {
		c.entries[key] = entry
		return
	}
	if len(c.entries) >= len(c.order) {
		delete(c.entries, c.order[c.next])
	}
	c.order[c.next] = key
	c.next = (c.next + 1) % len(c.order)
	c.entries[key] = entry
}

// WAFMetrics reports execution-local WAF analysis work. It is separate from
// StatsOutput because it is operational telemetry rather than customer-facing
// scan statistics.
type WAFMetrics struct {
	Calls            uint64
	Bytes            uint64
	RegexEvaluations uint64
	PrefilterSkips   uint64
	Duration         time.Duration
	// CacheHits counts the responses whose verdict came from a page already
	// fingerprinted in this scan, so the regex pass was skipped.
	CacheHits uint64
}

// GetWAFMetrics returns an atomic snapshot suitable for progress logging while
// requests are still executing.
func (t *Tracker) GetWAFMetrics() WAFMetrics {
	return WAFMetrics{
		Calls:            t.wafCalls.Load(),
		Bytes:            t.wafBytes.Load(),
		RegexEvaluations: t.wafRegexes.Load(),
		PrefilterSkips:   t.wafSkips.Load(),
		Duration:         time.Duration(t.wafDuration.Load()),
		CacheHits:        t.wafHits.Load(),
	}
}

func (t *Tracker) incrementCounter(m *mapsutil.SyncLockMap[string, *atomic.Int32], key string) {
	counter, ok := m.Get(key)
	if !ok {
		counter = t.getOrCreateCounter(m, key)
	}
	counter.Add(1)
}

// getOrCreateCounter returns the counter stored for key, creating and storing
// it when it is still absent. Only creation is serialized, so concurrent first
// hits for the same key all end up incrementing one counter; the Add itself
// stays outside the lock.
func (t *Tracker) getOrCreateCounter(m *mapsutil.SyncLockMap[string, *atomic.Int32], key string) *atomic.Int32 {
	t.counterMu.Lock()
	defer t.counterMu.Unlock()

	// Re-check under the lock: another goroutine may have created the counter
	// between the caller's first Get and this point.
	if counter, ok := m.Get(key); ok {
		return counter
	}
	counter := new(atomic.Int32)
	_ = m.Set(key, counter)
	return counter
}

type StatsOutput struct {
	StatusCodeStats map[string]int `json:"status_code_stats"`
	ErrorStats      map[string]int `json:"error_stats"`
	WAFStats        map[string]int `json:"waf_stats"`
}

func (t *Tracker) GetStats() *StatsOutput {
	stats := &StatsOutput{
		StatusCodeStats: make(map[string]int),
		ErrorStats:      make(map[string]int),
		WAFStats:        make(map[string]int),
	}
	_ = t.errorCodes.Iterate(func(k string, v *atomic.Int32) error {
		stats.ErrorStats[k] = int(v.Load())
		return nil
	})
	_ = t.statusCodes.Iterate(func(k string, v *atomic.Int32) error {
		stats.StatusCodeStats[k] = int(v.Load())
		return nil
	})
	_ = t.wafDetected.Iterate(func(k string, v *atomic.Int32) error {
		waf, ok := t.wafDetector.GetWAF(k)
		if !ok {
			return nil
		}
		stats.WAFStats[waf.Name] = int(v.Load())
		return nil
	})
	return stats
}

// DisplayTopStats prints the most relevant statistics for CLI
func (t *Tracker) DisplayTopStats(noColor bool) {
	stats := t.GetStats()

	if len(stats.StatusCodeStats) > 0 {
		fmt.Printf("\n%s\n", aurora.Bold(aurora.Blue("Top Status Codes:")))
		topStatusCodes := getTopN(stats.StatusCodeStats, 6)
		for _, item := range topStatusCodes {
			if noColor {
				fmt.Printf("  %s: %d\n", item.Key, item.Value)
			} else {
				color := getStatusCodeColor(item.Key)
				fmt.Printf("  %s: %d\n", aurora.Colorize(item.Key, color), item.Value)
			}
		}
	}

	if len(stats.ErrorStats) > 0 {
		fmt.Printf("\n%s\n", aurora.Bold(aurora.Red("Top Errors:")))
		topErrors := getTopN(stats.ErrorStats, 5)
		for _, item := range topErrors {
			if noColor {
				fmt.Printf("  %s: %d\n", item.Key, item.Value)
			} else {
				fmt.Printf("  %s: %d\n", aurora.Red(item.Key), item.Value)
			}
		}
	}

	if len(stats.WAFStats) > 0 {
		fmt.Printf("\n%s\n", aurora.Bold(aurora.Yellow("WAF Detections:")))
		for name, count := range stats.WAFStats {
			if noColor {
				fmt.Printf("  %s: %d\n", name, count)
			} else {
				fmt.Printf("  %s: %d\n", aurora.Yellow(name), count)
			}
		}
	}
}

// Helper struct for sorting
type kv struct {
	Key   string
	Value int
}

// getTopN returns top N items from a map, sorted by value
func getTopN(m map[string]int, n int) []kv {
	var items []kv
	for k, v := range m {
		items = append(items, kv{k, v})
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].Value > items[j].Value
	})

	if len(items) > n {
		items = items[:n]
	}
	return items
}

// getStatusCodeColor returns appropriate color for status code
func getStatusCodeColor(statusCode string) aurora.Color {
	code, _ := strconv.Atoi(statusCode)
	switch {
	case code >= 200 && code < 300:
		return aurora.GreenFg
	case code >= 300 && code < 400:
		return aurora.BlueFg
	case code >= 400 && code < 500:
		return aurora.YellowFg
	case code >= 500:
		return aurora.RedFg
	default:
		return aurora.WhiteFg
	}
}
