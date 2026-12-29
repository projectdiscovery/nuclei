package hostratelimit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"golang.org/x/time/rate"
)

type PerHostRateLimitPool struct {
	cache       *expirable.LRU[string, *rateLimitEntry]
	capacity    int
	mu          sync.Mutex
	options     *types.Options
	maxLifetime time.Duration // Maximum lifetime for entries regardless of access

	hits      atomic.Uint64
	misses    atomic.Uint64
	evictions atomic.Uint64

	// closed is set by Close. A GetOrCreate that was waiting on mu while the pool
	// shut down would otherwise create a limiter after the drain, and a request
	// that queued on it would never be released.
	closed bool
	// evicted holds the limiters the cache dropped without stopping them.
	// Capacity and TTL eviction must not release a waiter mid-scan, or a host
	// whose workers are all queued would skip its budget, but nothing else will
	// ever stop them either: the pool keeps them so Close can release them.
	evicted *evictedLimiters
}

// evictedLimiters remembers the limiters the cache dropped. It is a value of its
// own rather than a field read through the pool, because the cache's eviction
// callback holds it and the cache outlives the pool: the expiration goroutine of
// the LRU never stops, so a callback that captured the pool would keep the pool
// and its options alive for every engine lifecycle in the process.
//
// A limiter is only held while requests wait on it. Once the last of them
// leaves, the recorder forgets it and the GC takes it: a scan over a million
// hosts would otherwise hold every limiter its cache ever dropped until Close.
type evictedLimiters struct {
	mu       sync.Mutex
	limiters map[*PerHostRateLimiter]struct{}
}

func newEvictedLimiters() *evictedLimiters {
	return &evictedLimiters{limiters: make(map[*PerHostRateLimiter]struct{})}
}

// remember keeps a limiter the cache dropped while requests wait on it, so Close
// can release them. Nothing waiting means nothing to release.
func (e *evictedLimiters) remember(l *PerHostRateLimiter) {
	if l == nil {
		return
	}
	// The count is read under the same lock a leaving waiter's forget takes, so
	// the two are ordered. Waiter left before this read: the count is zero and
	// nothing is remembered. Waiter leaves after the limiter was remembered: its
	// forget finds the limiter in the map and drops it.
	e.mu.Lock()
	defer e.mu.Unlock()
	if l.Waiting() == 0 {
		return
	}
	e.limiters[l] = struct{}{}
}

// forget drops a limiter once nothing waits on it any more. A request that
// queued again while this ran keeps it: the counter is read under the lock the
// queueing request added itself under.
func (e *evictedLimiters) forget(l *PerHostRateLimiter) {
	if l == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if l.Waiting() > 0 {
		return
	}
	delete(e.limiters, l)
}

// release stops every remembered limiter and forgets it. The pool is going away,
// so no request may stay blocked on a budget that will never admit it.
func (e *evictedLimiters) release() {
	e.mu.Lock()
	limiters := e.limiters
	e.limiters = make(map[*PerHostRateLimiter]struct{}, len(limiters))
	e.mu.Unlock()
	for l := range limiters {
		l.Stop()
	}
}

// len is the number of limiters still held for their waiters.
func (e *evictedLimiters) len() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.limiters)
}

// ppsWindowSize is the number of recent request timestamps tracked per host
// for pps calculation (heuristic balance between precision and memory)
const ppsWindowSize = 100

type rateLimitEntry struct {
	limiter        *PerHostRateLimiter
	createdAt      time.Time
	accessCount    atomic.Uint64
	requestCount   atomic.Uint64
	firstRequestAt atomic.Int64 // UnixNano timestamp
	lastRequestAt  atomic.Int64 // UnixNano timestamp

	// Fixed-size circular buffer of recent request timestamps for pps
	// calculation: avoids the re-allocations of a sliding slice window
	requestTimestamps [ppsWindowSize]int64
	tsHead            int // next write position
	tsCount           int // number of valid entries (up to ppsWindowSize)
	requestMu         sync.Mutex
}

// PerHostRateLimiter serializes admission for one normalized host.
type PerHostRateLimiter struct {
	limiter   *rate.Limiter
	ctx       context.Context
	cancel    context.CancelFunc
	admission chan struct{}
	unlimited bool
	mu        sync.RWMutex
	limit     uint
	duration  time.Duration
	// waiting is the number of requests queued on this host's budget. The pool
	// keeps an evicted limiter for Close only while this is above zero, and a
	// caller can read it to tell a waiting request from one that has not arrived.
	waiting atomic.Int64
	// onBlocked, when a test sets it, is called by a request that has passed
	// admission and is about to wait for its token. The counter above cannot
	// tell a request that is blocked from one that is about to be, and a test
	// that evicts on the counter alone can miss the state it means to test.
	onBlocked func()
	// evicted is the recorder of the pool that dropped this limiter from its
	// cache. A request that queues on it after that puts it back, and the last
	// one to leave takes it out again.
	evicted atomic.Pointer[evictedLimiters]
}

// Waiting is the number of requests currently queued on this host's budget,
// including the one holding the admission slot while it waits for its token.
func (l *PerHostRateLimiter) Waiting() int64 {
	return l.waiting.Load()
}

// Wait blocks until the host budget admits one request or ctx is canceled.
func (l *PerHostRateLimiter) Wait(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	if l == nil || l.ctx == nil || l.ctx.Err() != nil {
		return nil
	}
	l.mu.RLock()
	unlimited := l.unlimited
	l.mu.RUnlock()
	if unlimited {
		return nil
	}

	l.waiting.Add(1)
	defer func() {
		if l.waiting.Add(-1) == 0 {
			if evicted := l.evicted.Load(); evicted != nil {
				evicted.forget(l)
			}
		}
	}()
	// The cache may have dropped this limiter before the request queued, so it
	// is put back for Close to release while the request waits.
	if evicted := l.evicted.Load(); evicted != nil {
		evicted.remember(l)
	}
	select {
	case l.admission <- struct{}{}:
		defer func() { <-l.admission }()
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-l.ctx.Done():
		return nil
	}

	l.mu.RLock()
	if l.unlimited {
		l.mu.RUnlock()
		return nil
	}
	reservation := l.limiter.Reserve()
	l.mu.RUnlock()
	if !reservation.OK() {
		return fmt.Errorf("host rate limiter cannot reserve one request")
	}
	delay := reservation.Delay()
	if delay <= 0 {
		return nil
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()
	if l.onBlocked != nil {
		l.onBlocked()
	}
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		reservation.Cancel()
		return context.Cause(ctx)
	case <-l.ctx.Done():
		reservation.Cancel()
		return nil
	}
}

// Take waits for one request using a non-cancelable context.
func (l *PerHostRateLimiter) Take() {
	if err := l.Wait(context.Background()); err != nil {
		gologger.Warning().Msgf("Could not take per-host rate limit: %s", err)
	}
}

// CanTake reports whether the limiter can admit a request immediately.
func (l *PerHostRateLimiter) CanTake() bool {
	if l == nil || l.ctx == nil {
		return true
	}
	if l.ctx.Err() != nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.unlimited || (len(l.admission) == 0 && l.limiter.Tokens() > 0)
}

// GetLimit returns the current request budget for the configured duration.
func (l *PerHostRateLimiter) GetLimit() uint {
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.limit
}

// SetLimit changes the request budget while preserving the configured duration.
func (l *PerHostRateLimiter) SetLimit(limit uint) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.limit = limit
	l.configureLocked()
}

// SetDuration changes the duration over which the request budget is refilled.
func (l *PerHostRateLimiter) SetDuration(duration time.Duration) {
	if duration <= 0 {
		panic("rate limit duration must be positive")
	}
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.duration = duration
	l.configureLocked()
}

func (l *PerHostRateLimiter) configureLocked() {
	if l.duration == 0 {
		l.unlimited = true
		return
	}
	requestsPerSecond := rate.Limit(float64(l.limit) / l.duration.Seconds())
	if l.limiter == nil {
		l.limiter = rate.NewLimiter(requestsPerSecond, int(l.limit))
	} else {
		l.limiter.SetLimit(requestsPerSecond)
		l.limiter.SetBurst(int(l.limit))
	}
	if l.admission == nil {
		l.admission = make(chan struct{}, 1)
	}
	l.unlimited = false
}

// Stop releases current and future waiters without reporting a scan error.
func (l *PerHostRateLimiter) Stop() {
	if l != nil && l.cancel != nil {
		l.cancel()
	}
}

func NewPerHostRateLimitPool(size int, maxIdleTime, maxLifetime time.Duration, options *types.Options) *PerHostRateLimitPool {
	if size < 0 {
		size = 0
	}
	// For global scan tracking, use very long TTL to keep entries for entire scan duration
	// Default to 24 hours if not specified, which should cover even very long scans
	if maxIdleTime == 0 {
		maxIdleTime = 24 * time.Hour
	}
	if maxLifetime == 0 {
		maxLifetime = 24 * time.Hour
	}

	ttl := maxIdleTime
	if maxLifetime < maxIdleTime {
		ttl = maxLifetime
	}

	evicted := newEvictedLimiters()
	cache := expirable.NewLRU[string, *rateLimitEntry](
		size,
		func(key string, value *rateLimitEntry) {
			gologger.Debug().Msgf("[perhost-ratelimit-pool] Evicted rate limiter for %s (age: %v, accesses: %d)",
				key, time.Since(value.createdAt), value.accessCount.Load())
			if value != nil && value.limiter != nil {
				value.limiter.evicted.Store(evicted)
				evicted.remember(value.limiter)
			}
		},
		ttl,
	)
	pool := &PerHostRateLimitPool{
		cache:       cache,
		capacity:    size,
		options:     options,
		maxLifetime: maxLifetime,
		evicted:     evicted,
	}

	pool.cache.Purge()

	return pool
}

func (p *PerHostRateLimitPool) GetOrCreate(
	host string,
) (*PerHostRateLimiter, error) {
	normalizedHost := NormalizeHostPort(host)

	// Try to get entry (this refreshes TTL in expirable LRU)
	if entry, ok := p.cache.Get(normalizedHost); ok {
		// Check if entry has exceeded maxLifetime
		if p.maxLifetime > 0 && time.Since(entry.createdAt) > p.maxLifetime {
			// Entry is too old, need to evict and recreate
			// Acquire lock to safely evict
			p.mu.Lock()
			// Double-check after acquiring lock (another goroutine might have evicted it)
			if entry, ok := p.cache.Peek(normalizedHost); ok {
				// Check maxLifetime again (entry might have been replaced)
				if time.Since(entry.createdAt) > p.maxLifetime {
					p.cache.Remove(normalizedHost)
					p.evictions.Add(1)
					// Fall through to create new entry
				} else {
					// Entry was replaced or is now valid
					entry.accessCount.Add(1)
					p.hits.Add(1)
					p.mu.Unlock()
					return entry.limiter, nil
				}
			}
			// Entry was evicted or doesn't exist, continue to create new one
		} else {
			// Entry is valid (not expired by maxLifetime)
			entry.accessCount.Add(1)
			p.hits.Add(1)
			return entry.limiter, nil
		}
	} else {
		// Entry doesn't exist, acquire lock to create
		p.mu.Lock()
	}

	// At this point we have the lock and need to create a new entry
	defer p.mu.Unlock()

	if p.closed {
		return nil, ErrPoolClosed
	}

	// Double-check after acquiring lock (another goroutine might have created it)
	if entry, ok := p.cache.Peek(normalizedHost); ok {
		// Check maxLifetime
		if p.maxLifetime > 0 && time.Since(entry.createdAt) > p.maxLifetime {
			// Entry is too old, evict it
			p.cache.Remove(normalizedHost)
			p.evictions.Add(1)
		} else {
			// Entry exists and is valid
			entry.accessCount.Add(1)
			p.hits.Add(1)
			return entry.limiter, nil
		}
	}

	p.misses.Add(1)

	// Create new rate limiter for this host
	limiter, err := newPerHostRateLimiter(p.options)
	if err != nil {
		return nil, err
	}

	entry := &rateLimitEntry{
		limiter:   limiter,
		createdAt: time.Now(),
	}
	entry.accessCount.Store(1)

	evicted := p.cache.Add(normalizedHost, entry)
	if evicted {
		p.evictions.Add(1)
	}

	return limiter, nil
}

// newPerHostRateLimiter continuously refills every finite host budget instead
// of starting one fixed-window timer goroutine per host. Apart from producing
// steadier target pressure, this keeps a large host pool cheap and prevents
// several concurrent engines from consuming the whole window at once.
func newPerHostRateLimiter(options *types.Options) (*PerHostRateLimiter, error) {
	ctx, cancel := context.WithCancel(context.Background())
	if options == nil {
		return &PerHostRateLimiter{ctx: ctx, cancel: cancel, unlimited: true, limit: math.MaxUint32, duration: time.Millisecond}, nil
	}
	if options.RateLimit < 0 {
		cancel()
		return nil, fmt.Errorf("rate limit must not be negative: %d", options.RateLimit)
	}
	if options.RateLimitDuration < 0 {
		cancel()
		return nil, fmt.Errorf("rate limit duration must not be negative: %s", options.RateLimitDuration)
	}
	if options.RateLimit == 0 || options.RateLimitDuration == 0 {
		return &PerHostRateLimiter{ctx: ctx, cancel: cancel, unlimited: true, limit: math.MaxUint32, duration: time.Millisecond}, nil
	}
	requestsPerSecond := rate.Limit(float64(options.RateLimit) / options.RateLimitDuration.Seconds())
	return &PerHostRateLimiter{
		limiter:   rate.NewLimiter(requestsPerSecond, options.RateLimit),
		ctx:       ctx,
		cancel:    cancel,
		admission: make(chan struct{}, 1),
		limit:     uint(options.RateLimit),
		duration:  options.RateLimitDuration,
	}, nil
}

func (p *PerHostRateLimitPool) EvictHost(host string) bool {
	normalizedHost := NormalizeHostPort(host)

	existed := p.cache.Remove(normalizedHost)
	if existed {
		p.evictions.Add(1)
	}
	return existed
}

// ErrPoolClosed is returned by GetOrCreate once the pool has been closed: a
// limiter created after the shutdown drain would keep its waiters until their own
// timers fired.
var ErrPoolClosed = errors.New("per-host rate limit pool is closed")

func (p *PerHostRateLimitPool) EvictAll() {
	p.mu.Lock()
	defer p.mu.Unlock()

	keys := p.cache.Keys()
	for _, key := range keys {
		if entry, ok := p.cache.Peek(key); ok && entry != nil && entry.limiter != nil {
			entry.limiter.Stop()
		}
	}
	count := p.cache.Len()
	// Purge fires the eviction callback for whatever is left, which is what
	// remembers the limiters it drops, so the drain comes after it: draining
	// first would leave the limiters Purge drops waiting on a budget that never
	// admits them.
	p.cache.Purge()
	p.evictions.Add(uint64(count))
	p.evicted.release()
}

func (p *PerHostRateLimitPool) Size() int {
	return p.cache.Len()
}

func (p *PerHostRateLimitPool) Stats() RateLimitPoolStats {
	return RateLimitPoolStats{
		Hits:      p.hits.Load(),
		Misses:    p.misses.Load(),
		Evictions: p.evictions.Load(),
		Size:      p.Size(),
	}
}

// Close stops the pool: no limiter is created after it, and every request still
// waiting on one is released. EvictAll alone leaves the pool usable, which is
// what the callers that purge mid-scan expect.
func (p *PerHostRateLimitPool) Close() {
	// The flag is set before the drain so a create that is waiting on the lock
	// cannot slip a limiter in after it. That create returns ErrPoolClosed, and
	// one that got the lock first has its limiter in the cache for EvictAll.
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()

	p.EvictAll()
}

type RateLimitPoolStats struct {
	Hits      uint64
	Misses    uint64
	Evictions uint64
	Size      int
}

func (p *PerHostRateLimitPool) GetLimiterForHost(host string) (*PerHostRateLimiter, bool) {
	normalizedHost := NormalizeHostPort(host)

	if entry, ok := p.cache.Peek(normalizedHost); ok {
		return entry.limiter, true
	}
	return nil, false
}

func (p *PerHostRateLimitPool) ListAllLimiters() []string {
	return p.cache.Keys()
}

type RateLimitInfo struct {
	Host        string
	CreatedAt   time.Time
	AccessCount uint64
	Age         time.Duration
}

func (p *PerHostRateLimitPool) GetRateLimitInfo(host string) *RateLimitInfo {
	normalizedHost := NormalizeHostPort(host)

	entry, ok := p.cache.Peek(normalizedHost)
	if !ok {
		return nil
	}

	now := time.Now()

	return &RateLimitInfo{
		Host:        normalizedHost,
		CreatedAt:   entry.createdAt,
		AccessCount: entry.accessCount.Load(),
		Age:         now.Sub(entry.createdAt),
	}
}

func (p *PerHostRateLimitPool) GetAllRateLimitInfo() []*RateLimitInfo {
	infos := []*RateLimitInfo{}
	for _, key := range p.cache.Keys() {
		if info := p.GetRateLimitInfo(key); info != nil {
			infos = append(infos, info)
		}
	}
	return infos
}

func (p *PerHostRateLimitPool) Resize(size int) int {
	evicted := p.cache.Resize(size)
	p.capacity = size
	return evicted
}

func (p *PerHostRateLimitPool) Cap() int {
	return p.capacity
}

// RecordRequest records a request timestamp for a host to calculate pps
func (p *PerHostRateLimitPool) RecordRequest(host string) {
	normalizedHost := NormalizeHostPort(host)
	entry, ok := p.cache.Peek(normalizedHost)
	if !ok || entry == nil {
		return
	}

	now := time.Now().UnixNano()
	entry.requestCount.Add(1)

	// Set first request time if not set
	if entry.firstRequestAt.Load() == 0 {
		entry.firstRequestAt.Store(now)
	}
	entry.lastRequestAt.Store(now)

	// Track recent timestamps for pps calculation (circular buffer, no re-allocs)
	entry.requestMu.Lock()
	entry.requestTimestamps[entry.tsHead] = now
	entry.tsHead = (entry.tsHead + 1) % ppsWindowSize
	if entry.tsCount < ppsWindowSize {
		entry.tsCount++
	}
	entry.requestMu.Unlock()
}

// calculatePPS calculates requests per second for a host based on recent requests
func (p *PerHostRateLimitPool) calculatePPS(entry *rateLimitEntry) float64 {
	if entry == nil {
		return 0
	}

	entry.requestMu.Lock()
	defer entry.requestMu.Unlock()

	if entry.tsCount < 2 {
		// Need at least 2 requests to calculate pps
		return 0
	}

	now := time.Now().UnixNano()
	// Calculate pps based on requests in the last second, walking the circular
	// buffer backwards from the most recent timestamp
	oneSecondAgo := now - int64(time.Second)
	recentRequests := 0
	for i := 0; i < entry.tsCount; i++ {
		idx := (entry.tsHead - 1 - i + 2*ppsWindowSize) % ppsWindowSize
		if entry.requestTimestamps[idx] >= oneSecondAgo {
			recentRequests++
		} else {
			break
		}
	}

	// If we have recent requests, use them; otherwise calculate from total time span
	if recentRequests > 0 {
		return float64(recentRequests)
	}

	// Fallback: calculate average pps from first to last request
	first := entry.firstRequestAt.Load()
	last := entry.lastRequestAt.Load()
	if first == 0 || last == 0 || last <= first {
		return 0
	}

	duration := time.Duration(last - first)
	if duration <= 0 {
		return 0
	}

	totalRequests := entry.requestCount.Load()
	if totalRequests < 2 {
		return 0
	}

	return float64(totalRequests) / duration.Seconds()
}

func (p *PerHostRateLimitPool) PrintStats() {
	stats := p.Stats()
	if stats.Size == 0 {
		return
	}
	var hitRate float64
	if total := stats.Hits + stats.Misses; total > 0 {
		hitRate = float64(stats.Hits) * 100 / float64(total)
	}
	gologger.Info().Msgf("[perhost-ratelimit-pool] Rate limit stats: Hits=%d Misses=%d HitRate=%.1f%% Hosts=%d",
		stats.Hits, stats.Misses, hitRate, stats.Size)
}

// PrintPerHostPPSStats prints requests per second for each host
func (p *PerHostRateLimitPool) PrintPerHostPPSStats() {
	if p.Size() == 0 {
		return
	}

	type hostStat struct {
		host     string
		pps      float64
		requests uint64
		age      time.Duration
	}

	// Collect stats under lock, log after releasing it to avoid blocking
	// concurrent GetOrCreate/RecordRequest callers during slow I/O
	p.mu.Lock()
	hostStats := []hostStat{}
	for _, key := range p.cache.Keys() {
		entry, ok := p.cache.Peek(key)
		if !ok || entry == nil {
			continue
		}

		hostStats = append(hostStats, hostStat{
			host:     key,
			pps:      p.calculatePPS(entry),
			requests: entry.requestCount.Load(),
			age:      time.Since(entry.createdAt),
		})
	}
	p.mu.Unlock()

	if len(hostStats) == 0 {
		return
	}

	gologger.Info().Msgf("[perhost-ratelimit-pool] Per-host requests per second (pps):")
	for _, stat := range hostStats {
		gologger.Info().Msgf("  %s: %.2f pps (total: %d requests, age: %v)",
			stat.host, stat.pps, stat.requests, stat.age.Round(time.Second))
	}
}
