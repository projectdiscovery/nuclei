package http

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Timing-dependent assertions in this package follow two rules.
//
// An assertion about how many requests a scan keeps in flight at once uses an
// overlapGauge: the requests hold each other at the server until the wanted
// number has arrived, so the test observes the concurrency the scan produces
// instead of hoping a sleep is long enough for it to show up on the runner at
// hand. A scan that runs fewer requests at once than wanted fails on the count,
// not on the clock, and a passing run pays no wait at all.
//
// An assertion about how long something takes is an upper bound with at least
// 1.5x headroom over the behaviour it bounds, and a lower bound at most 0.7x of
// it. A bound tight enough to tell two neighbouring durations apart measures the
// runner rather than the code, so it is widened until it does not.
const overlapAllowance = 2 * time.Second

// overlapGauge is an http.Handler that reports how many of its requests were in
// flight at once. Requests that arrive before the wanted number is reached wait
// for each other, and are all answered once it arrives, so a scan that really
// runs that many at once pays nothing. A scan that does not is caught after
// overlapAllowance with the count it did reach.
type overlapGauge struct {
	want      atomic.Int32
	allowance time.Duration
	status    int

	active  atomic.Int32
	maximum atomic.Int32
	served  atomic.Int32

	mu     sync.Mutex
	seen   int32
	opened bool
	gate   chan struct{}
}

func newOverlapGauge(want int32) *overlapGauge {
	gauge := &overlapGauge{allowance: overlapAllowance, status: http.StatusOK}
	gauge.reset(want)
	return gauge
}

// reset clears the gauge for another run and sets how many requests that run
// should keep in flight at once.
func (g *overlapGauge) reset(want int32) {
	g.want.Store(want)
	g.active.Store(0)
	g.maximum.Store(0)
	g.served.Store(0)

	g.mu.Lock()
	defer g.mu.Unlock()
	g.seen = 0
	g.opened = false
	g.gate = make(chan struct{})
}

func (g *overlapGauge) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	current := g.active.Add(1)
	for previous := g.maximum.Load(); current > previous && !g.maximum.CompareAndSwap(previous, current); previous = g.maximum.Load() {
	}

	g.mu.Lock()
	if !g.opened {
		g.seen++
		if g.seen >= g.want.Load() {
			g.opened = true
			close(g.gate)
		}
	}
	gate := g.gate
	g.mu.Unlock()

	timer := time.NewTimer(g.allowance)
	select {
	case <-gate:
	case <-timer.C:
		g.mu.Lock()
		if !g.opened {
			g.opened = true
			close(gate)
		}
		g.mu.Unlock()
	}
	timer.Stop()

	g.active.Add(-1)
	g.served.Add(1)
	writer.WriteHeader(g.status)
}

// requireReached fails with the number of requests the run actually kept in
// flight at once when it never reached want.
func (g *overlapGauge) requireReached(t *testing.T, want int32, what string) {
	t.Helper()
	if reached := g.maximum.Load(); reached < want {
		t.Fatalf("%s kept %d requests in flight at once, wanted at least %d", what, reached, want)
	}
}
