// Package hostlimit keeps each host to the load it can take during a scan.
//
// Controller is the queue scheduler's per-host limit and rate. Limiter adapts
// in-flight requests per endpoint to its latency and errors for every scan, and
// stays separate so raw connections can hold their own bound.
//
// Every host has one adaptive limit: the requests it may have in flight, which
// the queue scheduler also uses as the number of templates it may run on the
// host at once. The limit starts low and grows as the host answers:
//
//   - A host that has never answered gets InitialLimit requests at a time, so
//     a dead or tarpitting host holds a couple of workers rather than dozens
//     until the host errors cache gives up on it.
//   - Each answer raises the limit, by one until the host first throttles and
//     by one per limit's worth of answers after that, up to MaxLimit.
//   - A 429, or a 503 that names Retry-After, pauses the host for Retry-After,
//     halves its limit once per pause, and sets a request rate from what the
//     host served before it complained. The rate then rises slowly while the
//     host keeps up with it. The request that was throttled can be sent again
//     once the pause ends, so a rate-limited host loses no findings.
//   - Any other answer below 500, a 404 included, counts as the host coping:
//     most of a scan's requests are answered 404. Server errors and transport
//     errors change nothing; the host errors cache handles hosts that stop
//     answering.
//   - MaxRate caps the requests per second of every host, before and after it
//     throttles. Many web application firewalls ban an address that sends too
//     fast instead of answering 429, so the cap applies from the first request.
//
// A nil *Controller is valid and does nothing, so callers need no checks.
package hostlimit

import (
	"context"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"golang.org/x/time/rate"
)

const (
	// DefaultInitialLimit is the limit of a host that has not answered yet.
	DefaultInitialLimit = 2
	// DefaultPause is the pause after a throttling answer without Retry-After.
	DefaultPause = 2 * time.Second
	// DefaultMaxPause caps the pause a Retry-After can ask for.
	DefaultMaxPause = 30 * time.Second
	// DefaultMaxHosts is how many hosts are tracked before idle ones are
	// dropped. The queue scheduler forgets a host when it leaves the window,
	// so this only bounds hosts that templates reach on their own.
	DefaultMaxHosts = 65536
	// minRate is the lowest request rate a host is slowed to, per second.
	minRate = 1.0
	// minWindow is the shortest stretch of answers whose rate is trusted as
	// what the host sustains. A shorter one is a burst against a fresh budget.
	minWindow = 3 * time.Second
)

// Config tunes a Controller or a Limiter. Zero fields take the defaults.
type Config struct {
	// Initial is the limit an endpoint starts with for the adaptive limiter.
	Initial int
	// Min and Max bound the adaptive limiter's limit.
	Min, Max int
	// Tolerance is how much the window median latency may exceed the baseline
	// before the endpoint counts as strained (2 = twice the baseline).
	Tolerance float64
	// Window is how many latency samples one control decision uses.
	Window int

	// MaxLimit is the limit of a host that answers without complaint.
	MaxLimit int
	// InitialLimit is the limit of a host that has not answered yet.
	InitialLimit int
	// DefaultPause is the pause after a throttling answer that names no
	// Retry-After.
	DefaultPause time.Duration
	// MaxPause caps the pause a Retry-After can ask for.
	MaxPause time.Duration
	// MaxHosts is how many hosts are tracked before idle ones are dropped.
	MaxHosts int
	// MaxRate is the most requests per second one host gets. A rate set
	// after the host throttles stays under it too. Zero means no limit until
	// the host throttles.
	MaxRate float64
}

// Controller holds the per-host limits of one scan. It is safe for
// concurrent use.
type Controller struct {
	cfg       Config
	minWindow time.Duration

	mu          sync.Mutex
	hosts       map[string]*host
	subscribers map[int]func(key string)
	nextSub     int

	throttled     atomic.Uint64
	resent        atomic.Uint64
	hostsThrottle atomic.Uint64
	paused        atomic.Int64 // total pause time set, in ns
}

type host struct {
	limit     float64 // requests in flight allowed
	inflight  int
	waiters   int
	throttled bool // the host has throttled at least once
	wake      chan struct{}

	pausedUntil time.Time
	// noDecreaseUntil stops the throttling answers to requests sent before
	// the last decrease from decreasing again
	noDecreaseUntil time.Time

	limiter      *rate.Limiter // nil until the host throttles
	lastIncrease time.Time
	lastDelayed  time.Time // last time the rate held a request back
	holdUntil    time.Time // no rate increase before this

	windowStart time.Time // answers are counted from here
	answers     int
}

// NewController returns a Controller for cfg.
func NewController(cfg Config) *Controller {
	if cfg.MaxLimit <= 0 {
		cfg.MaxLimit = 25
	}
	if cfg.InitialLimit <= 0 {
		cfg.InitialLimit = DefaultInitialLimit
	}
	cfg.InitialLimit = min(cfg.InitialLimit, cfg.MaxLimit)
	if cfg.DefaultPause <= 0 {
		cfg.DefaultPause = DefaultPause
	}
	if cfg.MaxPause <= 0 {
		cfg.MaxPause = DefaultMaxPause
	}
	if cfg.MaxHosts <= 0 {
		cfg.MaxHosts = DefaultMaxHosts
	}
	return &Controller{
		cfg:         cfg,
		minWindow:   minWindow,
		hosts:       make(map[string]*host),
		subscribers: make(map[int]func(string)),
	}
}

// ForOptions returns a Controller for a scan run with options, or nil when
// the scan strategy doesn't use one. Only the queue scheduler does, so the
// other strategies keep their behaviour exactly.
func ForOptions(options *types.Options) *Controller {
	if options == nil || !strings.EqualFold(options.ScanStrategy, scanstrategy.Queue.String()) {
		return nil
	}
	return NewController(Config{
		MaxLimit: max(1, options.CurrentTemplateThreads()),
		MaxRate:  options.QueueHostRateLimit(),
	})
}

// Key returns the host whose limit a target uses: the address it is pinned
// to, or else its hostname, whatever the scheme, port or path.
func Key(input, customIP string) string {
	if customIP != "" {
		return customIP
	}
	return hostname(input)
}

// RequestKey returns the host whose limit a request to rawURL uses, for a
// request made while scanning target. The target's pinned address applies
// only to requests to the target's own hostname.
func RequestKey(rawURL string, target *contextargs.MetaInput) string {
	name := hostname(rawURL)
	if target != nil && target.CustomIP != "" && name == hostname(target.Input) {
		return target.CustomIP
	}
	return name
}

// KeyForContext returns the host whose limit a request to rawURL uses under
// ctx: the address the target is pinned to when rawURL names the target's own
// hostname, or else its hostname.
func KeyForContext(ctx context.Context, rawURL string) string {
	name := hostname(rawURL)
	if customIP := contextargs.ResolveOverride(ctx, name); customIP != "" {
		return customIP
	}
	return name
}

// hostname returns the lowercased hostname of a URL or host[:port].
func hostname(raw string) string {
	authority := raw
	// a scheme ends at the first "://", unless a path or query comes first
	if i := strings.Index(authority, "://"); i >= 0 && !strings.ContainsAny(authority[:i], "/?#") {
		authority = authority[i+3:]
	}
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	if name, _, err := net.SplitHostPort(authority); err == nil {
		authority = name
	}
	return strings.ToLower(strings.Trim(authority, "[]"))
}

// Subscribe calls fn with a host's key whenever its limit or pause changes,
// and returns the func that stops the calls. fn runs outside the controller's
// lock and may call back into it.
func (c *Controller) Subscribe(fn func(key string)) (unsubscribe func()) {
	if c == nil || fn == nil {
		return func() {}
	}
	c.mu.Lock()
	id := c.nextSub
	c.nextSub++
	c.subscribers[id] = fn
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		delete(c.subscribers, id)
		c.mu.Unlock()
	}
}

// notify tells the subscribers that key changed. The caller must not hold
// c.mu.
func (c *Controller) notify(key string) {
	c.mu.Lock()
	subscribers := make([]func(string), 0, len(c.subscribers))
	for _, fn := range c.subscribers {
		subscribers = append(subscribers, fn)
	}
	c.mu.Unlock()
	for _, fn := range subscribers {
		fn(key)
	}
}

// get returns the state of key, creating it. The caller holds c.mu.
func (c *Controller) get(key string, now time.Time) *host {
	if h, ok := c.hosts[key]; ok {
		return h
	}
	if len(c.hosts) >= c.cfg.MaxHosts {
		c.sweep(now)
	}
	h := &host{limit: float64(c.cfg.InitialLimit), wake: make(chan struct{}), windowStart: now}
	if c.cfg.MaxRate > 0 {
		h.limiter = rate.NewLimiter(rate.Limit(c.cfg.MaxRate), 1)
	}
	c.hosts[key] = h
	return h
}

// sweep drops the hosts nothing is using. The caller holds c.mu.
func (c *Controller) sweep(now time.Time) {
	for key, h := range c.hosts {
		if h.idle(now) {
			delete(c.hosts, key)
		}
	}
}

func (h *host) idle(now time.Time) bool {
	return h.inflight == 0 && h.waiters == 0 && !now.Before(h.pausedUntil)
}

// signal wakes the callers waiting on h. The caller holds c.mu.
func (h *host) signal() {
	close(h.wake)
	h.wake = make(chan struct{})
}

// Forget drops the state of key unless a request is using it, so a host that
// is done stops taking memory. A later request to it starts over.
func (c *Controller) Forget(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.hosts[key]; ok && h.idle(time.Now()) {
		delete(c.hosts, key)
	}
}

// Limit returns how many requests key may have in flight. A host that is not
// tracked has the initial limit.
func (c *Controller) Limit(key string) int {
	if c == nil {
		return math.MaxInt
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.hosts[key]; ok {
		return max(1, int(h.limit))
	}
	return c.cfg.InitialLimit
}

// PausedUntil returns the end of key's pause, or zero when it is not paused.
func (c *Controller) PausedUntil(key string) time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.hosts[key]; ok && time.Now().Before(h.pausedUntil) {
		return h.pausedUntil
	}
	return time.Time{}
}

// Acquire waits until key may have one more request in flight: past its
// pause, under its limit and within its rate. The returned release must be
// called once the request is done.
func (c *Controller) Acquire(ctx context.Context, key string) (release func(), err error) {
	if c == nil || key == "" {
		return func() {}, nil
	}
	return c.waitTurn(ctx, key, true)
}

// WaitResend waits until key's pause is over and its rate allows one more
// request, for resending a request that was throttled. It takes no slot: the
// request resent still holds the one it acquired.
func (c *Controller) WaitResend(ctx context.Context, key string) error {
	if c == nil || key == "" {
		return nil
	}
	if _, err := c.waitTurn(ctx, key, false); err != nil {
		return err
	}
	c.resent.Add(1)
	return nil
}

// WaitRate waits until key's pause is over and its rate allows one more
// request. Protocols other than http use it: the scheduler already keeps
// their templates on a host within its limit.
func (c *Controller) WaitRate(ctx context.Context, key string) error {
	if c == nil || key == "" {
		return nil
	}
	_, err := c.waitTurn(ctx, key, false)
	return err
}

// waitTurn waits until key is past its pause and, when slot is set, under its
// limit, then takes one request from its rate. A pause that starts while the
// request waits for its rate sends it back to waiting, so nothing goes out
// during a pause.
func (c *Controller) waitTurn(ctx context.Context, key string, slot bool) (release func(), err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	noop := func() {}
	for {
		if err := ctx.Err(); err != nil {
			return noop, context.Cause(ctx)
		}
		c.mu.Lock()
		now := time.Now()
		h := c.get(key, now)
		paused := now.Before(h.pausedUntil)
		if paused || (slot && h.inflight >= max(1, int(h.limit))) {
			var wait time.Duration
			if paused {
				wait = h.pausedUntil.Sub(now)
			}
			h.waiters++
			wake := h.wake
			c.mu.Unlock()
			err := waitFor(ctx, wake, wait)
			c.mu.Lock()
			h.waiters--
			c.mu.Unlock()
			if err != nil {
				return noop, err
			}
			continue
		}

		release := noop
		if slot {
			h.inflight++
			release = c.releaser(h)
		}
		reservation, delay := h.reserve(now)
		c.mu.Unlock()
		if delay <= 0 {
			return release, nil
		}
		if err := sleep(ctx, delay); err != nil {
			// the token was never used, so the next request can have it
			reservation.Cancel()
			release()
			return noop, err
		}
		c.mu.Lock()
		paused = time.Now().Before(h.pausedUntil)
		c.mu.Unlock()
		if !paused {
			return release, nil
		}
		release()
	}
}

// reserve takes one request from h's rate and returns the reservation and how
// long it must wait for it. The caller holds c.mu.
func (h *host) reserve(now time.Time) (*rate.Reservation, time.Duration) {
	if h.limiter == nil {
		return nil, 0
	}
	reservation := h.limiter.ReserveN(now, 1)
	delay := reservation.DelayFrom(now)
	if delay > 0 {
		h.lastDelayed = now
	}
	return reservation, delay
}

// releaser returns the func that gives back one in-flight request of h, once.
func (c *Controller) releaser(h *host) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			h.inflight--
			h.signal()
			c.mu.Unlock()
		})
	}
}

// Throttling reports whether an answer asks the client to slow down, and for
// how long: a 429, or a 503 that names Retry-After. A bare 503 is often a
// broken backend that answers 503 to everything, which slowing down would
// not fix.
func Throttling(statusCode int, retryAfterHeader string) (bool, time.Duration) {
	switch statusCode {
	case http.StatusTooManyRequests:
		return true, hostbackoff.RetryAfter(retryAfterHeader)
	case http.StatusServiceUnavailable:
		if retryAfterGiven(retryAfterHeader) {
			return true, hostbackoff.RetryAfter(retryAfterHeader)
		}
	}
	return false, 0
}

// retryAfterGiven reports whether header is a valid Retry-After value,
// including a delay of 0.
func retryAfterGiven(header string) bool {
	header = strings.TrimSpace(header)
	if header == "" {
		return false
	}
	if strings.Trim(header, "0123456789") == "" {
		return true
	}
	_, err := http.ParseTime(header)
	return err == nil
}

// ObserveResponse records an HTTP answer from key and reports whether it
// throttled.
func (c *Controller) ObserveResponse(key string, resp *http.Response) bool {
	if c == nil || resp == nil {
		return false
	}
	return c.Observe(key, resp.StatusCode, resp.Header.Get("Retry-After"))
}

// Observe records an answer from key with statusCode and reports whether it
// throttled. A status of 0 means no answer and changes nothing.
func (c *Controller) Observe(key string, statusCode int, retryAfterHeader string) (throttled bool) {
	if c == nil || key == "" || statusCode <= 0 {
		return false
	}
	throttling, retryAfter := Throttling(statusCode, retryAfterHeader)
	if throttling {
		c.throttle(key, retryAfter)
		return true
	}
	// a server error says the host is struggling, so it earns no more load
	if statusCode >= http.StatusInternalServerError {
		return false
	}
	c.answered(key)
	return false
}

// ObserveDial records a connection attempt to address, a host[:port] or URL.
// A connection that opened is an answer; a failed one changes nothing.
func (c *Controller) ObserveDial(address string, err error) {
	c.ObserveDialContext(context.Background(), address, err)
}

// ObserveDialContext records a connection attempt to address made under ctx.
// The target's pinned address applies only when address names the target's own
// hostname. A connection that opened is an answer; a failed one changes
// nothing.
func (c *Controller) ObserveDialContext(ctx context.Context, address string, err error) {
	if c == nil || err != nil {
		return
	}
	c.answered(KeyForContext(ctx, address))
}

// answered records that key answered without complaint.
func (c *Controller) answered(key string) {
	if key == "" {
		return
	}
	c.mu.Lock()
	now := time.Now()
	h := c.get(key, now)
	before := int(h.limit)
	// answers to requests sent before a pause belong to no window
	if !now.Before(h.windowStart) {
		h.answers++
	}
	if h.limit < float64(c.cfg.MaxLimit) {
		if h.throttled {
			// after a complaint, about one more per round of answers
			h.limit += 1 / h.limit
		} else {
			h.limit++
		}
		h.limit = math.Min(h.limit, float64(c.cfg.MaxLimit))
	}
	h.raiseRate(now, c.cfg.MaxRate)
	changed := int(h.limit) != before
	if changed {
		h.signal()
	}
	c.mu.Unlock()
	if changed {
		c.notify(key)
	}
}

// raiseRate lets the rate of a host that throttled before rise while the
// host keeps up: by 5% a second, or 1% once the rate was measured over a long
// window. Time spent paused, held, or with the rate not limiting anything
// doesn't count, so the estimate can't drift above what the host takes while
// nothing tests it. The caller holds c.mu.
func (h *host) raiseRate(now time.Time, ceiling float64) {
	// before a host throttles its rate is the ceiling, if any, and stays there
	if h.limiter == nil || !h.throttled {
		return
	}
	if now.Before(h.pausedUntil) || now.Before(h.holdUntil) || now.Sub(h.lastDelayed) > time.Second {
		h.lastIncrease = now
		return
	}
	elapsed := now.Sub(h.lastIncrease)
	if elapsed < 100*time.Millisecond {
		return
	}
	step := 0.05
	if !h.holdUntil.IsZero() {
		step = 0.01
	}
	next := float64(h.limiter.Limit()) * (1 + step*math.Min(elapsed.Seconds(), 1))
	if ceiling > 0 {
		next = math.Min(next, ceiling)
	}
	h.limiter.SetLimitAt(now, rate.Limit(next))
	h.lastIncrease = now
}

// throttle records a throttling answer from key that asked for retryAfter.
func (c *Controller) throttle(key string, retryAfter time.Duration) {
	c.throttled.Add(1)
	pause := retryAfter
	if pause <= 0 {
		pause = c.cfg.DefaultPause
	}
	pause = min(pause, c.cfg.MaxPause)

	c.mu.Lock()
	now := time.Now()
	h := c.get(key, now)
	if !h.throttled {
		c.hostsThrottle.Add(1)
	}
	h.throttled = true

	extended := false
	if until := now.Add(pause); until.After(h.pausedUntil) {
		if now.After(h.pausedUntil) {
			c.paused.Add(int64(pause))
		} else {
			c.paused.Add(int64(until.Sub(h.pausedUntil)))
		}
		h.pausedUntil = until
		extended = true
	}
	if now.Before(h.noDecreaseUntil) {
		// still the same episode: an extended pause extends the guard too, so
		// an answer arriving after the first deadline doesn't halve again
		h.noDecreaseUntil = h.pausedUntil
		h.signal()
		until := h.pausedUntil
		c.mu.Unlock()
		if extended {
			c.notifyAt(key, until)
		}
		return
	}

	// one decrease per pause: the answers to requests already in flight
	// throttle too and must not compound it
	h.noDecreaseUntil = h.pausedUntil
	h.limit = math.Max(1, h.limit/2)
	var next float64
	if window := now.Sub(h.windowStart); window >= c.minWindow && h.answers > 0 {
		// what the host served over a long window is a fair estimate of what
		// it sustains, so settle just under it and hold there for a while
		next = 0.9 * float64(h.answers) / window.Seconds()
		h.holdUntil = h.pausedUntil.Add(60 * time.Second)
	} else {
		// a short window was a burst against a fresh budget: halve what got
		// through, or the current rate if that is lower
		current := float64(h.answers) / math.Max(window.Seconds(), 0.1)
		if h.limiter != nil {
			current = math.Min(current, float64(h.limiter.Limit()))
		}
		if current <= 0 {
			current = h.limit
		}
		next = current / 2
	}
	next = math.Max(minRate, next)
	if c.cfg.MaxRate > 0 {
		next = math.Min(next, c.cfg.MaxRate)
	}
	if h.limiter == nil {
		h.limiter = rate.NewLimiter(rate.Limit(next), 1)
	} else {
		h.limiter.SetLimitAt(now, rate.Limit(next))
	}
	h.lastIncrease = h.pausedUntil
	h.windowStart = h.pausedUntil
	h.answers = 0
	h.signal()
	until := h.pausedUntil
	c.mu.Unlock()

	c.notify(key)
	c.notifyAt(key, until)
}

// notifyAt tells the subscribers about key again when its pause ends.
func (c *Controller) notifyAt(key string, until time.Time) {
	time.AfterFunc(time.Until(until), func() {
		c.mu.Lock()
		if h, ok := c.hosts[key]; ok {
			h.signal()
		}
		c.mu.Unlock()
		c.notify(key)
	})
}

// Stats is what a Controller did during a scan.
type Stats struct {
	// Throttled is the number of throttling answers.
	Throttled uint64
	// Hosts is the number of hosts that throttled.
	Hosts uint64
	// Resent is the number of throttled requests sent again.
	Resent uint64
	// Paused is the total time hosts spent paused.
	Paused time.Duration
}

// Stats returns what the controller did so far.
func (c *Controller) Stats() Stats {
	if c == nil {
		return Stats{}
	}
	return Stats{
		Throttled: c.throttled.Load(),
		Hosts:     c.hostsThrottle.Load(),
		Resent:    c.resent.Load(),
		Paused:    time.Duration(c.paused.Load()),
	}
}

// waitFor waits for wake, for d when it is positive, or for ctx.
func waitFor(ctx context.Context, wake <-chan struct{}, d time.Duration) error {
	var timeout <-chan time.Time
	if d > 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-wake:
		return nil
	case <-timeout:
		return nil
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return nil
	}
}
