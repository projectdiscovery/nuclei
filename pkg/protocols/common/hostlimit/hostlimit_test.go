package hostlimit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNilControllerDoesNothing(t *testing.T) {
	var c *Controller
	release, err := c.Acquire(context.Background(), "h")
	require.NoError(t, err)
	release()
	assert.False(t, c.Observe("h", 429, ""))
	c.ObserveDial("h:80", nil)
	c.Forget("h")
	assert.NoError(t, c.WaitResend(context.Background(), "h"))
	assert.True(t, c.PausedUntil("h").IsZero())
	assert.Equal(t, Stats{}, c.Stats())
	c.Subscribe(func(string) {})()
}

func TestForOptions(t *testing.T) {
	options := types.DefaultOptions()
	options.ScanStrategy = "template-spray"
	assert.Nil(t, ForOptions(options), "template-spray gets no controller")
	options.ScanStrategy = "host-spray"
	assert.Nil(t, ForOptions(options), "host-spray gets no controller")
	options.ScanStrategy = "queue"
	options.TemplateThreads = 7
	c := ForOptions(options)
	require.NotNil(t, c)
	assert.Equal(t, 7, c.cfg.MaxLimit, "the limit of a healthy host is -c")
}

func TestKeys(t *testing.T) {
	assert.Equal(t, "example.com", Key("https://Example.com:8443/x", ""))
	assert.Equal(t, "10.0.0.1", Key("https://example.com", "10.0.0.1"))
	assert.Equal(t, "::1", Key("[::1]:22", ""))
	assert.Equal(t, "example.com", Key("example.com/r?u=http://other.test", ""))

	//nolint:exhaustruct // only the input and its pinned address matter
	target := &contextargs.MetaInput{Input: "https://example.com", CustomIP: "10.0.0.1"}
	assert.Equal(t, "10.0.0.1", RequestKey("https://example.com:8443/login", target), "the target's own host uses its pinned address")
	assert.Equal(t, "other.test", RequestKey("https://other.test/", target), "another host keeps its own name")
	assert.Equal(t, "example.com", RequestKey("https://example.com/", nil))
}

func TestKeyForContext(t *testing.T) {
	//nolint:exhaustruct // only the input and its pinned address matter
	pinned := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://Example.com:8443/x", CustomIP: "10.0.0.2"})
	assert.Equal(t, "10.0.0.2", KeyForContext(pinned, "example.com:22"), "the target's own hostname uses its pinned address")
	assert.Equal(t, "10.0.0.2", KeyForContext(pinned, "https://example.com:8443/path"))
	assert.Equal(t, "10.0.0.2", KeyForContext(pinned, "EXAMPLE.COM.:22"), "case and trailing dot match the target")
	assert.Equal(t, "other.test", KeyForContext(pinned, "https://OTHER.test:443/x"), "another hostname keeps its own name")
	assert.Equal(t, "example.com", KeyForContext(context.Background(), "https://example.com:8443/x"))

	//nolint:exhaustruct // only the input and its pinned address matter
	idna := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://bücher.test:8443/x", CustomIP: "10.0.0.3"})
	assert.Equal(t, "10.0.0.3", KeyForContext(idna, "xn--bcher-kva.test:22"))
	//nolint:exhaustruct // only the input and its pinned address matter
	ipv6 := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://[2001:db8::1]:8443", CustomIP: "10.0.0.4"})
	assert.Equal(t, "10.0.0.4", KeyForContext(ipv6, "[2001:db8::1]:22"))
}

func TestObserveDialContextUsesPinnedIP(t *testing.T) {
	c := NewController(Config{MaxLimit: 5})
	//nolint:exhaustruct // only the input and its pinned address matter
	pinned := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://example.com", CustomIP: "10.0.0.2"})
	var heard []string
	unsubscribe := c.Subscribe(func(key string) { heard = append(heard, key) })
	defer unsubscribe()

	c.ObserveDialContext(pinned, "example.com:22", nil)
	assert.Equal(t, 3, c.Limit("10.0.0.2"), "the opened dial raised the pinned address state")
	assert.Equal(t, DefaultInitialLimit, c.Limit("example.com"), "the hostname state was untouched")
	assert.Contains(t, heard, "10.0.0.2", "the scheduler hears about the pinned address")

	c.ObserveDialContext(pinned, "example.com:22", errors.New("refused"))
	assert.Equal(t, 3, c.Limit("10.0.0.2"), "a failed dial is no answer")

	c.ObserveDialContext(pinned, "other.test:22", nil)
	assert.Equal(t, 3, c.Limit("other.test"))
	assert.Equal(t, 3, c.Limit("10.0.0.2"))
}

// A host that has not answered gets the initial limit; each answer raises it
// by one until it reaches the maximum.
func TestLimitOpensAsTheHostAnswers(t *testing.T) {
	c := NewController(Config{MaxLimit: 5})
	assert.Equal(t, DefaultInitialLimit, c.Limit("h"))
	for want := 3; want <= 5; want++ {
		c.Observe("h", 200, "")
		assert.Equal(t, want, c.Limit("h"))
	}
	c.Observe("h", 404, "")
	c.Observe("h", 500, "")
	assert.Equal(t, 5, c.Limit("h"), "never past the maximum; 404 and 500 count as answers")

	c.ObserveDial("other:22", errors.New("refused"))
	assert.Equal(t, DefaultInitialLimit, c.Limit("other"), "a failed dial is no answer")
	c.ObserveDial("other:22", nil)
	assert.Equal(t, 3, c.Limit("other"), "an opened connection is an answer")
}

// Acquire never lets more requests than the limit be in flight.
func TestAcquireHoldsTheLimit(t *testing.T) {
	c := NewController(Config{MaxLimit: 4})
	var inflight, peak atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := c.Acquire(context.Background(), "h")
			require.NoError(t, err)
			n := inflight.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			inflight.Add(-1)
			c.Observe("h", 200, "")
			release()
		}()
	}
	wg.Wait()
	assert.LessOrEqual(t, peak.Load(), int32(4))
	assert.GreaterOrEqual(t, peak.Load(), int32(2))
}

// A host at its limit wakes a waiter as soon as a request is released, and a
// cancelled waiter returns.
func TestAcquireWaitsForASlot(t *testing.T) {
	c := NewController(Config{MaxLimit: 1})
	release, err := c.Acquire(context.Background(), "h")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancelled := make(chan error, 1)
	go func() {
		_, err := c.Acquire(ctx, "h")
		cancelled <- err
	}()
	cancel()
	select {
	case err := <-cancelled:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("a cancelled waiter stayed blocked")
	}

	got := make(chan struct{})
	go func() {
		r, err := c.Acquire(context.Background(), "h")
		assert.NoError(t, err)
		r()
		close(got)
	}()
	select {
	case <-got:
		t.Fatal("a second request got in past the limit")
	case <-time.After(30 * time.Millisecond):
	}
	release()
	release() // releasing twice gives back one slot
	select {
	case <-got:
	case <-time.After(time.Second):
		t.Fatal("the waiter was not woken by the release")
	}
}

// A throttling answer pauses the host for Retry-After, capped, and halves its
// limit once per pause however many throttling answers arrive.
func TestThrottlePausesAndHalvesOnce(t *testing.T) {
	c := NewController(Config{MaxLimit: 16, MaxPause: 200 * time.Millisecond})
	for range 14 {
		c.Observe("h", 200, "")
	}
	require.Equal(t, 16, c.Limit("h"))

	assert.True(t, c.Observe("h", 429, "1"))
	paused := c.PausedUntil("h")
	require.False(t, paused.IsZero())
	assert.WithinDuration(t, time.Now().Add(200*time.Millisecond), paused, 50*time.Millisecond, "Retry-After is capped")
	assert.Equal(t, 8, c.Limit("h"))

	for range 5 {
		c.Observe("h", 429, "")
	}
	assert.Equal(t, 8, c.Limit("h"), "answers already in flight don't decrease again")

	assert.False(t, c.Observe("h", 503, ""), "a 503 without Retry-After is no throttle")
	assert.True(t, c.Observe("other", 503, "1"), "a 503 with Retry-After is")

	stats := c.Stats()
	assert.Equal(t, uint64(7), stats.Throttled)
	assert.Equal(t, uint64(2), stats.Hosts)
}

// Acquire and WaitResend wait for the pause to end; a subscriber hears about
// the pause and its end.
func TestPauseHoldsRequests(t *testing.T) {
	c := NewController(Config{MaxLimit: 4, DefaultPause: 80 * time.Millisecond})
	var mu sync.Mutex
	var heard []time.Time
	unsubscribe := c.Subscribe(func(key string) {
		if key != "h" {
			return
		}
		mu.Lock()
		heard = append(heard, time.Now())
		mu.Unlock()
	})
	defer unsubscribe()

	start := time.Now()
	c.Observe("h", 429, "")
	release, err := c.Acquire(context.Background(), "h")
	require.NoError(t, err)
	release()
	assert.GreaterOrEqual(t, time.Since(start), 70*time.Millisecond, "Acquire waited out the pause")

	c.Observe("x", 429, "")
	before := time.Now()
	require.NoError(t, c.WaitResend(context.Background(), "x"))
	assert.GreaterOrEqual(t, time.Since(before), 60*time.Millisecond, "WaitResend waited out the pause")
	assert.Equal(t, uint64(1), c.Stats().Resent)

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(heard) >= 2
	}, time.Second, 5*time.Millisecond, "the subscriber heard of the pause and of its end")
}

// After a throttle over a long window the rate settles just under what the
// host served, and it doesn't rise while the rate limits nothing.
func TestRateFromServedWindow(t *testing.T) {
	c := NewController(Config{MaxLimit: 10, DefaultPause: time.Millisecond})
	c.minWindow = 50 * time.Millisecond
	for range 20 {
		c.Observe("h", 200, "")
	}
	time.Sleep(60 * time.Millisecond)
	c.Observe("h", 429, "")

	c.mu.Lock()
	h := c.hosts["h"]
	require.NotNil(t, h.limiter)
	got := float64(h.limiter.Limit())
	c.mu.Unlock()
	// 20 answers over at least 60ms is at most 333/s; 0.9 of that
	assert.Greater(t, got, minRate)
	assert.Less(t, got, 0.9*20/0.06+1)

	// answers that aren't held back by the rate leave it alone
	time.Sleep(5 * time.Millisecond)
	for range 50 {
		c.Observe("h", 200, "")
	}
	c.mu.Lock()
	after := float64(h.limiter.Limit())
	c.mu.Unlock()
	assert.InDelta(t, got, after, 1e-9, "the rate drifted while nothing tested it")
}

// Forget drops an idle host, and keeps one with a request in flight.
func TestForget(t *testing.T) {
	c := NewController(Config{MaxLimit: 4})
	release, err := c.Acquire(context.Background(), "busy")
	require.NoError(t, err)
	c.Observe("idle", 200, "")

	c.Forget("busy")
	c.Forget("idle")
	c.mu.Lock()
	_, busy := c.hosts["busy"]
	_, idle := c.hosts["idle"]
	c.mu.Unlock()
	assert.True(t, busy, "a host with a request in flight is kept")
	assert.False(t, idle, "an idle host is dropped")
	release()
}

// Past MaxHosts, idle hosts are dropped to make room.
func TestMaxHostsSweepsIdleHosts(t *testing.T) {
	c := NewController(Config{MaxLimit: 4, MaxHosts: 3})
	for _, key := range []string{"a", "b", "c", "d"} {
		c.Observe(key, 200, "")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	assert.LessOrEqual(t, len(c.hosts), 3)
}

// MaxRate paces every host from its first request, before any throttling.
func TestMaxRateCapsAHostFromTheStart(t *testing.T) {
	c := NewController(Config{MaxLimit: 25, MaxRate: 100})
	start := time.Now()
	for range 21 {
		release, err := c.Acquire(context.Background(), "h")
		require.NoError(t, err)
		release()
	}
	// 21 requests at 100 a second, the first one free, take at least 200ms
	assert.GreaterOrEqual(t, time.Since(start), 180*time.Millisecond)

	other := time.Now()
	release, err := c.Acquire(context.Background(), "other")
	require.NoError(t, err)
	release()
	assert.Less(t, time.Since(other), 50*time.Millisecond, "each host has its own rate")
}

// A rate estimated after a throttle, or raised after it, never goes past
// MaxRate.
func TestThrottledRateStaysUnderMaxRate(t *testing.T) {
	c := NewController(Config{MaxLimit: 25, MaxRate: 10, DefaultPause: time.Millisecond})
	c.minWindow = 50 * time.Millisecond
	for range 200 {
		c.Observe("h", 200, "")
	}
	time.Sleep(60 * time.Millisecond)
	c.Observe("h", 429, "")

	c.mu.Lock()
	h := c.hosts["h"]
	got := float64(h.limiter.Limit())
	h.holdUntil = time.Time{}
	h.lastIncrease = time.Now().Add(-time.Second)
	h.lastDelayed = time.Now()
	h.raiseRate(time.Now(), c.cfg.MaxRate)
	raised := float64(h.limiter.Limit())
	c.mu.Unlock()
	assert.LessOrEqual(t, got, 10.0, "the served rate was about 3,000 a second")
	assert.LessOrEqual(t, raised, 10.0)
}

func TestForOptionsHostRateLimit(t *testing.T) {
	options := types.DefaultOptions()
	options.ScanStrategy = "queue"
	assert.InDelta(t, float64(types.DefaultQueueHostRateLimit), ForOptions(options).cfg.MaxRate, 0, "50 a second per host unless -rl is set")
	options.RateLimitSet, options.RateLimit = true, 20
	assert.InDelta(t, 20.0, ForOptions(options).cfg.MaxRate, 0, "-rl is per host")
	options.RateLimit = 0
	assert.Zero(t, ForOptions(options).cfg.MaxRate, "-rl 0 removes the cap")
}

// A request waiting for its rate token doesn't go out during a pause that
// starts while it waits; it waits for the pause to end.
func TestNoSendDuringAPauseThatStartsWhileWaiting(t *testing.T) {
	c := NewController(Config{MaxLimit: 5, MaxRate: 5, DefaultPause: 300 * time.Millisecond})
	release, err := c.Acquire(context.Background(), "h")
	require.NoError(t, err)
	release()

	start := time.Now()
	go func() {
		time.Sleep(50 * time.Millisecond)
		c.Observe("h", 429, "")
	}()
	release, err = c.Acquire(context.Background(), "h")
	require.NoError(t, err)
	release()
	// the token was due at about 200ms; the pause ends at about 350ms
	assert.GreaterOrEqual(t, time.Since(start), 330*time.Millisecond, "sent before the pause ended")
}

// A request that gives up waiting for its token gives the token back.
func TestAbandonedTokenGoesToTheNextRequest(t *testing.T) {
	c := NewController(Config{MaxLimit: 5, MaxRate: 2})
	release, err := c.Acquire(context.Background(), "h")
	require.NoError(t, err)
	release()
	start := time.Now()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = c.Acquire(ctx, "h")
	require.ErrorIs(t, err, context.DeadlineExceeded)

	release, err = c.Acquire(context.Background(), "h")
	require.NoError(t, err)
	release()
	// the next token is due at 500ms; without giving the abandoned one back
	// this request would wait until 1s
	assert.Less(t, time.Since(start), 800*time.Millisecond)
}

// Throttling answers that extend a pause, including one after the first
// deadline, halve the limit only once.
func TestExtendedPauseHalvesOnce(t *testing.T) {
	c := NewController(Config{MaxLimit: 16, DefaultPause: time.Second})
	for range 14 {
		c.Observe("h", 200, "")
	}
	require.Equal(t, 16, c.Limit("h"))
	c.Observe("h", 429, "")
	time.Sleep(600 * time.Millisecond)
	c.Observe("h", 429, "") // extends the pause to about 1.6s
	time.Sleep(600 * time.Millisecond)
	c.Observe("h", 429, "") // after the first deadline, inside the extended pause
	assert.Equal(t, 8, c.Limit("h"))
}

func TestThrottlingStatuses(t *testing.T) {
	for _, test := range []struct {
		status int
		header string
		want   bool
	}{
		{429, "", true},
		{429, "5", true},
		{503, "0", true},
		{503, "7", true},
		{503, "Wed, 21 Oct 2015 07:28:00 GMT", true},
		{503, "", false},
		{503, "soon", false},
		{500, "5", false},
		{404, "", false},
	} {
		got, _ := Throttling(test.status, test.header)
		assert.Equal(t, test.want, got, "%d with Retry-After %q", test.status, test.header)
	}
}

// A server error is no sign the host can take more, so it doesn't open a
// slot; any other answer does.
func TestServerErrorsDoNotOpenSlots(t *testing.T) {
	c := NewController(Config{MaxLimit: 5})
	c.Observe("h", 500, "")
	c.Observe("h", 502, "")
	assert.Equal(t, DefaultInitialLimit, c.Limit("h"))
	c.Observe("h", 404, "")
	assert.Equal(t, DefaultInitialLimit+1, c.Limit("h"))
}
