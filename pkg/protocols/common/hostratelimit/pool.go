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

	retained *retainedBudgets

	forgetMu   sync.Mutex
	forgetting map[string]struct{}
	// dropping marks a host whose entry is being removed without stopping its
	// limiter, so the eviction callback neither keeps it nor stops it.
	dropping map[string]struct{}

	hits      atomic.Uint64
	misses    atomic.Uint64
	evictions atomic.Uint64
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

// retainedBudgets keeps the limiters of recently evicted hosts so that a host
// that comes back inside the same scan keeps the budget it has already spent.
// The pool itself is bounded, so evicting a host used to hand it a fresh window
// the next time it was seen; this keeps a bounded tail of evicted limiters for
// that case. A limiter that falls out of the tail is dropped without stopping
// it: a request already waiting on it still holds the budget it is waiting for,
// and the limiter's context comes from context.Background(), so dropping it
// costs nothing.
// Only an explicit eviction or EvictAll releases a limiter.
type retainedBudgets struct {
	mu       sync.Mutex
	order    []string
	items    map[string]*rateLimitEntry
	capacity int
}

func newRetainedBudgets(capacity int) *retainedBudgets {
	if capacity < 0 {
		capacity = 0
	}
	return &retainedBudgets{
		items:    make(map[string]*rateLimitEntry, capacity),
		capacity: capacity,
	}
}

func (r *retainedBudgets) add(host string, entry *rateLimitEntry) {
	if r == nil || entry == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capacity == 0 {
		// The tail keeps nothing, so the entry is dropped here and left running.
		return
	}
	if _, ok := r.items[host]; !ok {
		r.order = append(r.order, host)
	}
	r.items[host] = entry
	for len(r.order) > r.capacity {
		oldest := r.order[0]
		r.order = r.order[1:]
		delete(r.items, oldest)
	}
}

// resize changes how many retained limiters are kept. The ones that no longer
// fit are dropped without being stopped, so a request waiting on one of them
// still gets its budget.
func (r *retainedBudgets) resize(capacity int) {
	if r == nil {
		return
	}
	if capacity < 0 {
		capacity = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.capacity = capacity
	for len(r.order) > r.capacity {
		oldest := r.order[0]
		r.order = r.order[1:]
		delete(r.items, oldest)
	}
}

// take removes the retained entry for host, so it is not stopped when it is
// restored into the pool.
func (r *retainedBudgets) take(host string) (*rateLimitEntry, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.items[host]
	if !ok {
		return nil, false
	}
	delete(r.items, host)
	r.dropOrderLocked(host)
	return entry, true
}

// dropOrderLocked removes host from the FIFO so a stale slot cannot evict a
// limiter that was retained again after this one was taken.
func (r *retainedBudgets) dropOrderLocked(host string) {
	for i, queued := range r.order {
		if queued == host {
			r.order = append(r.order[:i], r.order[i+1:]...)
			return
		}
	}
}

func (r *retainedBudgets) remove(host string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	entry, ok := r.items[host]
	if ok {
		delete(r.items, host)
		r.dropOrderLocked(host)
	}
	r.mu.Unlock()
	if ok && entry != nil {
		entry.limiter.Stop()
	}
	return ok
}

func (r *retainedBudgets) len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

func (r *retainedBudgets) purge() {
	if r == nil {
		return
	}
	r.mu.Lock()
	entries := make([]*rateLimitEntry, 0, len(r.items))
	for _, entry := range r.items {
		entries = append(entries, entry)
	}
	r.items = make(map[string]*rateLimitEntry, r.capacity)
	r.order = nil
	r.mu.Unlock()

	for _, entry := range entries {
		if entry != nil {
			entry.limiter.Stop()
		}
	}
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
	stopped   atomic.Bool
}

// afterAdmissionHook runs after a request takes the admission slot and before
// its reservation is checked. Tests set it to fire a Stop inside that window,
// which is otherwise a scheduler race.
var afterAdmissionHook func()

// Wait blocks until the host budget admits one request or ctx is canceled.
func (l *PerHostRateLimiter) Wait(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	if l == nil || l.ctx == nil {
		return nil
	}
	if l.isStopped() {
		// A stopped limiter has no budget to give. Admitting here would let the
		// request through unthrottled, which is the opposite of what this
		// limiter exists for. The check sits ahead of the unlimited fast path so
		// a released limiter is refused whether or not it had a budget.
		return ErrLimiterStopped
	}
	l.mu.RLock()
	unlimited := l.unlimited
	l.mu.RUnlock()
	if unlimited {
		return nil
	}

	select {
	case l.admission <- struct{}{}:
		defer func() { <-l.admission }()
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-l.ctx.Done():
		return ErrLimiterStopped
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
	if afterAdmissionHook != nil {
		afterAdmissionHook()
	}
	// A Stop that landed while this request held the admission slot leaves both
	// the admission send and the cancellation ready, so the select above can
	// take either of them. The budget is checked again here, before the request
	// is admitted: a stopped limiter has nothing to give.
	if l.isStopped() {
		reservation.Cancel()
		return ErrLimiterStopped
	}
	delay := reservation.Delay()
	if delay <= 0 {
		return nil
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		// The same race applies after the wait: the timer and the cancellation
		// can both be ready.
		return l.admitAfterWait()
	case <-ctx.Done():
		reservation.Cancel()
		return context.Cause(ctx)
	case <-l.ctx.Done():
		reservation.Cancel()
		return ErrLimiterStopped
	}
}

// admitAfterWait decides whether a request whose budget has come due may go
// through. The timer and a release can be ready at the same moment, so the
// budget is checked once more after the wait rather than only before it.
func (l *PerHostRateLimiter) admitAfterWait() error {
	if l.isStopped() {
		return ErrLimiterStopped
	}
	return nil
}

// Take waits for one request using a non-cancelable context.
func (l *PerHostRateLimiter) Take() {
	err := l.Wait(context.Background())
	if err == nil || errors.Is(err, ErrLimiterStopped) {
		// A limiter released while a request was waiting is expected at shutdown,
		// not something to warn about.
		return
	}
	gologger.Warning().Msgf("Could not take per-host rate limit: %s", err)
}

// CanTake reports whether the limiter can admit a request immediately.
func (l *PerHostRateLimiter) CanTake() bool {
	if l == nil || l.ctx == nil {
		return true
	}
	if l.isStopped() {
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
	if l == nil {
		return
	}
	l.stopped.Store(true)
	if l.cancel != nil {
		l.cancel()
	}
}

// isStopped reports whether the limiter has been released. A stopped limiter
// refuses admission instead of admitting on cancellation.
func (l *PerHostRateLimiter) isStopped() bool {
	if l == nil {
		return false
	}
	return l.stopped.Load()
}

// ErrLimiterStopped is returned when a request reaches a limiter that has been
// released, so it is not admitted unthrottled.
var ErrLimiterStopped = fmt.Errorf("host rate limiter stopped")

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

	pool := &PerHostRateLimitPool{
		capacity:    size,
		options:     options,
		maxLifetime: maxLifetime,
	}
	// A bounded pool hands a returning host a fresh window unless the limiter it
	// had is kept, so the same number of hosts is remembered on either side of
	// the eviction: at most size live limiters and size retained ones.
	pool.retained = newRetainedBudgets(size)
	pool.forgetting = make(map[string]struct{})
	pool.dropping = make(map[string]struct{})
	pool.cache = expirable.NewLRU[string, *rateLimitEntry](
		size,
		func(key string, value *rateLimitEntry) {
			// The callback runs once per removal, whether the entry left because
			// the pool was full, because it was replaced, or because the host was
			// forgotten, so it is the one place the eviction is counted.
			pool.evictions.Add(1)
			if value == nil {
				return
			}
			gologger.Debug().Msgf("[perhost-ratelimit-pool] Evicted rate limiter for %s (age: %v, accesses: %d)",
				key, time.Since(value.createdAt), value.accessCount.Load())
			pool.retain(key, value)
		},
		ttl,
	)

	pool.cache.Purge()

	return pool
}

// retain hands an evicted limiter to the retained tail, unless the eviction was
// an explicit request to forget the host: forgetting one host must not disturb
// the budget another host is still holding in the tail.
func (p *PerHostRateLimitPool) retain(host string, entry *rateLimitEntry) {
	p.forgetMu.Lock()
	_, forgetting := p.forgetting[host]
	if forgetting {
		delete(p.forgetting, host)
	}
	_, dropping := p.dropping[host]
	if dropping {
		delete(p.dropping, host)
	}
	p.forgetMu.Unlock()

	if dropping {
		// An entry that ran out its lifetime is dropped without being stopped: a
		// request may still be waiting on this limiter's budget, and stopping it
		// would fail that request with ErrLimiterStopped and stop its template.
		// Nothing else holds the limiter, so it is collected with its last waiter.
		return
	}
	if forgetting {
		entry.limiter.Stop()
		return
	}
	p.retained.add(host, entry)
}

func (p *PerHostRateLimitPool) forget(host string) {
	p.forgetMu.Lock()
	p.forgetting[host] = struct{}{}
	p.forgetMu.Unlock()
}

func (p *PerHostRateLimitPool) endForget(host string) {
	p.forgetMu.Lock()
	delete(p.forgetting, host)
	p.forgetMu.Unlock()
}

func (p *PerHostRateLimitPool) GetOrCreate(
	host string,
) (*PerHostRateLimiter, error) {
	normalizedHost := NormalizeHostPort(host)

	// One lock covers the whole decision: which entry is live, which one is
	// restored from the retained tail and which one is replaced. Evictions and
	// restores run under it too, so a tail entry cannot be restored while it is
	// being dropped.
	p.mu.Lock()
	defer p.mu.Unlock()

	if entry, ok := p.cache.Get(normalizedHost); ok && entry != nil {
		if p.maxLifetime <= 0 || time.Since(entry.createdAt) <= p.maxLifetime {
			entry.accessCount.Add(1)
			p.hits.Add(1)
			return entry.limiter, nil
		}
		p.dropLocked(normalizedHost)
	}

	// The host may have been evicted recently and still be inside the retained
	// tail. Restoring it keeps the budget it has already spent instead of
	// handing it a fresh window mid-scan.
	if entry, ok := p.retained.take(normalizedHost); ok && entry != nil {
		expired := p.maxLifetime > 0 && time.Since(entry.createdAt) > p.maxLifetime
		if !expired && !entry.limiter.isStopped() {
			entry.accessCount.Add(1)
			p.hits.Add(1)
			p.cache.Add(normalizedHost, entry)
			return entry.limiter, nil
		}
		// An expired entry is dropped without being stopped, as a dropped tail
		// entry is: a request already waiting on this limiter keeps the budget it
		// is waiting for, and a stopped one would fail it.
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

	p.cache.Add(normalizedHost, entry)

	return limiter, nil
}

// dropLocked removes host from the live pool without stopping its limiter and
// without retaining it, for an entry whose lifetime has run out. The caller
// holds p.mu.
func (p *PerHostRateLimitPool) dropLocked(host string) {
	p.forgetMu.Lock()
	p.dropping[host] = struct{}{}
	p.forgetMu.Unlock()

	p.cache.Remove(host)

	p.forgetMu.Lock()
	delete(p.dropping, host)
	p.forgetMu.Unlock()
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

	// An explicit eviction forgets the host, including a retained budget: the
	// caller asked for the host to be forgotten, not to keep its window. The
	// marker keeps the eviction callback from retaining it on the way out.
	// Serialized with the restore path so an overlapping replacement cannot
	// consume the marker.
	p.mu.Lock()
	defer p.mu.Unlock()

	p.forget(normalizedHost)
	existed := p.cache.Remove(normalizedHost)
	p.endForget(normalizedHost)
	if p.retained.remove(normalizedHost) {
		existed = true
	}
	return existed
}

func (p *PerHostRateLimitPool) EvictAll() {
	// Holding the pool lock keeps a concurrent GetOrCreate from restoring a
	// tail entry that is being purged, which would leave a live entry whose
	// limiter is stopped.
	p.mu.Lock()
	defer p.mu.Unlock()

	// Mark every live host as forgotten before the purge, so its eviction
	// callback stops its limiter instead of retaining it. A retained limiter can
	// displace a tail entry whose requests are still waiting, and the displaced
	// one is dropped without being stopped, so that waiter would outlive the
	// release.
	// The keys are read before forgetMu is taken: the cache's expiry goroutine
	// runs the eviction callback, which takes forgetMu, under the cache lock.
	keys := p.cache.Keys()
	p.forgetMu.Lock()
	for _, key := range keys {
		p.forgetting[key] = struct{}{}
	}
	p.forgetMu.Unlock()

	for _, key := range p.cache.Keys() {
		if entry, ok := p.cache.Peek(key); ok && entry != nil && entry.limiter != nil {
			entry.limiter.Stop()
		}
	}
	p.cache.Purge()
	// A host the expiry goroutine removed between the snapshot and the marking
	// went to the tail, which is purged below, and its marker was never
	// consumed. Clear what is left so it cannot release the next limiter that
	// host gets. EvictHost and dropLocked run under p.mu, so every marker left
	// for these keys is one this call wrote.
	p.forgetMu.Lock()
	for _, key := range keys {
		delete(p.forgetting, key)
	}
	p.forgetMu.Unlock()
	p.retained.purge()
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

func (p *PerHostRateLimitPool) Close() {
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
	p.mu.Lock()
	defer p.mu.Unlock()

	evicted := p.cache.Resize(size)
	p.capacity = size
	// The retained tail is bounded by the same number, so shrinking the pool
	// shrinks it too. A size of zero or less makes the live cache unbounded and
	// evicts nothing, so the tail keeps its budgets as well: dropping them would
	// hand those hosts a fresh window that no eviction called for.
	if size > 0 {
		p.retained.resize(size)
	}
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
