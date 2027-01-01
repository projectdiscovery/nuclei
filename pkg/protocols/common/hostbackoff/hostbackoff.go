// Package hostbackoff paces requests to a host that signals it is being
// overloaded, so a scan slows down instead of being blocked outright.
//
// nuclei already skips a host after repeated transport errors
// (pkg/protocols/common/hosterrorscache), which is all or nothing. A target
// that answers 429, or starts answering 403 to everything, is asking for less
// traffic rather than none, and the useful response is to keep scanning it more
// slowly.
//
// The control rule follows shipped practice rather than anything novel: a
// per-host delay that grows multiplicatively while the host complains and
// decays while it is healthy, with the host's own Retry-After honoured when it
// asks for longer. Scrapy's AutoThrottle, Heritrix and Googlebot's crawl
// capacity limit all work this way, and the asymmetry (a bad response may only
// slow the scan, never speed it up) is what keeps one lucky success from
// undoing a backoff.
package hostbackoff

import (
	"context"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gcache"
)

const (
	// DefaultStep is the delay applied the first time a host signals overload.
	DefaultStep = 250 * time.Millisecond
	// DefaultMax caps the per-host delay. Past this the host is better handled
	// by the host error cache, which skips it entirely.
	DefaultMax = 30 * time.Second
	// DefaultFactor grows the delay on each further complaint.
	DefaultFactor = 2.0
	// DefaultDecay shrinks the delay after a healthy response. It is far gentler
	// than the growth so that a scan recovers gradually rather than immediately
	// re-flooding a host that just recovered.
	DefaultDecay = 0.8
	// DefaultForbiddenStreak is how many consecutive 403s count as blocking. A
	// single 403 is ordinary (an endpoint the scan is not authorised for), but a
	// run of them usually means the host started refusing the scanner.
	DefaultForbiddenStreak = 5
	// DefaultMaxHosts bounds how many hosts are tracked at once, matching the
	// host error cache. A scan can carry millions of targets, so the state has
	// to be evictable; losing a host's entry only resets its delay, and the next
	// complaint earns it again.
	DefaultMaxHosts = 10000
)

// Config tunes the governor. The zero value is replaced by the defaults above.
type Config struct {
	Step            time.Duration
	Max             time.Duration
	Factor          float64
	Decay           float64
	ForbiddenStreak int
	MaxHosts        int
	// ExtraRecoveryStatuses are status codes that shrink the delay in addition to
	// 2xx and 3xx, such as 404 for a scan where most probes miss. None by
	// default. 429 and 503 always grow the delay, so listing them does nothing.
	ExtraRecoveryStatuses []int
}

func (c *Config) applyDefaults() {
	if c.Step <= 0 {
		c.Step = DefaultStep
	}
	if c.Max <= 0 {
		c.Max = DefaultMax
	}
	if c.Factor <= 1 {
		c.Factor = DefaultFactor
	}
	if c.Decay <= 0 || c.Decay >= 1 {
		c.Decay = DefaultDecay
	}
	if c.ForbiddenStreak <= 0 {
		c.ForbiddenStreak = DefaultForbiddenStreak
	}
	if c.MaxHosts <= 0 {
		c.MaxHosts = DefaultMaxHosts
	}
}

type hostState struct {
	delay     time.Duration
	forbidden int
	// reachable is set once the host has answered. A dial that fails before
	// then is a closed or filtered port, which is no reason to slow down.
	reachable bool
	// slots holds the end of each slot handed out to a wait and not given
	// back, oldest first. The next slot starts where the last one ends, or one
	// delay from now once that end has passed. Concurrent waits reserve
	// successive slots so a delay paces the host instead of holding a burst
	// and releasing it together.
	slots []time.Time
}

// Pacer decides how long requests to a host wait, from how that host answered
// before. Hosts are normalized host:port keys. Implementations must be safe for
// concurrent use. Embedding a Governor and overriding Observe is enough to
// change which answers slow a host down or let it recover.
//
// SDK users install one by setting HostBackoff on the options returned by
// NucleiEngine.GetExecuterOptions, before loading templates.
// ThreadSafeNucleiEngine has no way to set one yet.
type Pacer interface {
	// Wait pauses until the caller may send to host, or ctx is done.
	Wait(ctx context.Context, host string) error
	// WaitUntil is Wait, but never returns nil before earliest.
	WaitUntil(ctx context.Context, host string, earliest time.Time) error
	// Observe reports one response, or the transport error when there is none.
	Observe(host string, statusCode int, retryAfter time.Duration, err error)
	// ObserveDial reports one connection attempt, for protocols without a
	// response status.
	ObserveDial(host string, err error)
}

var _ Pacer = (*Governor)(nil)

// Governor is the default Pacer. It holds the per-host delay for a scan.
type Governor struct {
	cfg   Config
	mu    sync.Mutex
	hosts gcache.Cache[string, *hostState]
}

// New returns a governor using cfg, with unset fields defaulted.
func New(cfg Config) *Governor {
	cfg.applyDefaults()
	cfg.ExtraRecoveryStatuses = slices.Clone(cfg.ExtraRecoveryStatuses)
	return &Governor{cfg: cfg, hosts: gcache.New[string, *hostState](cfg.MaxHosts).ARC().Build()}
}

// Delay reports the current pause for a host, zero when it looks healthy.
func (g *Governor) Delay(host string) time.Duration {
	if g == nil || host == "" {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if state, err := g.hosts.GetIFPresent(host); err == nil && state != nil {
		return state.delay
	}
	return 0
}

// Wait pauses until this caller’s slot on the host. Callers that arrive
// together take successive slots of the current delay, so they do not all
// wake at once. It returns the context error if the scan is cancelled while
// waiting, so a stop is not held up by a long backoff. A cancelled wait gives
// its slot back; callers already holding later slots keep them.
func (g *Governor) Wait(ctx context.Context, host string) error {
	return g.WaitUntil(ctx, host, time.Time{})
}

// WaitUntil pauses until this caller's slot on the host, but never before
// earliest. The slot starts at max(last slot end or now+delay, earliest) and
// keeps the host paced one delay further, so a Retry-After longer than the
// capped delay is covered by the slot itself instead of a second wait.
func (g *Governor) WaitUntil(ctx context.Context, host string, earliest time.Time) error {
	if g == nil || host == "" {
		return waitUntil(ctx, earliest)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	g.mu.Lock()
	state, err := g.hosts.GetIFPresent(host)
	if err != nil || state == nil || state.delay <= 0 {
		g.mu.Unlock()
		return waitUntil(ctx, earliest)
	}
	now := time.Now()
	// A slot that already ended constrains no one.
	ended, _ := slices.BinarySearchFunc(state.slots, now, time.Time.Compare)
	state.slots = slices.Delete(state.slots, 0, ended)

	start := now.Add(state.delay)
	if n := len(state.slots); n > 0 {
		start = state.slots[n-1]
	}
	if earliest.After(start) {
		start = earliest
	}

	end := start.Add(state.delay)
	state.slots = append(state.slots, end)
	_ = g.hosts.Set(host, state)
	wait := start.Sub(now)
	g.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		g.release(state, end)
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func waitUntil(ctx context.Context, earliest time.Time) error {
	if earliest.IsZero() {
		return nil
	}
	wait := time.Until(earliest)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Observe feeds one response back to the governor. retryAfter is the parsed
// Retry-After header, zero when absent. err is the transport error, if any.
func (g *Governor) Observe(host string, statusCode int, retryAfter time.Duration, err error) {
	if g == nil || host == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	state := g.state(host)
	defer func() { _ = g.hosts.Set(host, state) }()
	if statusCode > 0 {
		state.reachable = true
	}

	if statusCode == http.StatusForbidden {
		state.forbidden++
	} else if g.isRecovery(statusCode) {
		state.forbidden = 0
	}
	// A 403 that names Retry-After is the host asking for a wait. The streak
	// is only for bare 403s, which are often just an unauthorised endpoint.
	if statusCode == http.StatusForbidden && retryAfter > 0 && state.forbidden < g.cfg.ForbiddenStreak {
		state.forbidden = g.cfg.ForbiddenStreak
	}

	if !g.isBlocking(statusCode, err, state) {
		// By default only a response that actually served (2xx/3xx) is evidence
		// the host recovered. A 404 or 500 is what most templates get back, and
		// treating it as healthy would wipe the delay on the next probe.
		if g.isRecovery(statusCode) {
			g.decay(state)
		}
		return
	}
	g.grow(state, retryAfter)
}

// ObserveDial feeds one connection attempt back to the governor, for
// protocols that have no response status to judge. A failed dial slows a host
// that accepted connections before, and a successful one counts as recovery.
// Errors on an established connection are the template's business, not the
// host asking for less.
func (g *Governor) ObserveDial(host string, err error) {
	if g == nil || host == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	state := g.state(host)
	switch {
	case err == nil:
		state.reachable = true
		g.decay(state)
	case state.reachable:
		g.grow(state, 0)
	default:
		// A port that never accepted is closed or filtered. Storing it would
		// fill the cache and evict hosts that actually have a delay.
		return
	}
	_ = g.hosts.Set(host, state)
}

// release gives back the slot ending at end. Slots after it belong to callers
// still waiting and keep their place. It does nothing when the slot is already
// gone because decay cleared the list or a later Wait pruned it.
func (g *Governor) release(state *hostState, end time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if i := slices.IndexFunc(state.slots, end.Equal); i >= 0 {
		state.slots = slices.Delete(state.slots, i, i+1)
	}
}

func (g *Governor) state(host string) *hostState {
	if state, err := g.hosts.GetIFPresent(host); err == nil && state != nil {
		return state
	}
	return &hostState{}
}

func (g *Governor) grow(state *hostState, retryAfter time.Duration) {
	next := state.delay
	if next <= 0 {
		next = g.cfg.Step
	} else {
		next = time.Duration(math.Min(float64(next)*g.cfg.Factor, float64(g.cfg.Max)))
	}
	// The host named a wait of its own; respect it when it is the longer of the
	// two, since it is the only figure that is not a guess.
	if retryAfter > next {
		next = retryAfter
	}
	if next > g.cfg.Max {
		next = g.cfg.Max
	}
	state.delay = next
}

func (g *Governor) decay(state *hostState) {
	state.delay = time.Duration(float64(state.delay) * g.cfg.Decay)
	if state.delay < g.cfg.Step {
		state.delay = 0
		state.slots = nil
	}
}

// isBlocking reports whether a response means the host wants less traffic.
func (g *Governor) isBlocking(statusCode int, err error, state *hostState) bool {
	if err != nil {
		return true
	}
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	case http.StatusForbidden:
		return state.forbidden >= g.cfg.ForbiddenStreak
	}
	return false
}

// isRecovery reports whether an answer is evidence the host recovered.
func (g *Governor) isRecovery(statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return false
	}
	return healthyStatus(statusCode) || slices.Contains(g.cfg.ExtraRecoveryStatuses, statusCode)
}

// healthyStatus reports whether the host served a normal response. Template
// misses and server errors are not recovery.
func healthyStatus(statusCode int) bool {
	return statusCode >= http.StatusOK && statusCode < http.StatusBadRequest
}

// RetryAfterValue parses a Retry-After header in either its delay-seconds or
// HTTP-date form. Delay-seconds is a non-negative decimal integer (RFC 9110);
// fractional and compound duration strings are rejected. A digit string that
// does not fit in a Duration saturates instead of being ignored. The boolean
// reports whether the header was present and valid, so a zero-second ask is
// told apart from an absent or unparsable one.
func RetryAfterValue(header string) (time.Duration, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if seconds, ok := delaySeconds(header); ok {
		return seconds, true
	}
	if when, err := http.ParseTime(header); err == nil {
		if wait := time.Until(when); wait > 0 {
			return wait, true
		}
		return 0, true
	}
	return 0, false
}

// RetryAfter returns the wait a valid Retry-After header asks for, zero when
// the header is absent, unparsable, or a date already in the past.
func RetryAfter(header string) time.Duration {
	wait, _ := RetryAfterValue(header)
	return wait
}

// delaySeconds parses a Retry-After delay-seconds value. The boolean is false
// when header is not a decimal integer.
func delaySeconds(header string) (time.Duration, bool) {
	if header == "" {
		return 0, false
	}
	for i := 0; i < len(header); i++ {
		if header[i] < '0' || header[i] > '9' {
			return 0, false
		}
	}
	const maxDuration = time.Duration(1<<63 - 1)
	const maxSeconds = uint64(maxDuration / time.Second)
	seconds, err := strconv.ParseUint(header, 10, 64)
	if err != nil || seconds > maxSeconds {
		return maxDuration, true
	}
	return time.Duration(seconds) * time.Second, true
}
