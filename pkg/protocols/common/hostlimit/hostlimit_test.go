package hostlimit

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// In-flight requests per endpoint never exceed the limit.
func TestNeverExceedsLimit(t *testing.T) {
	l := New(Config{Initial: 4, Min: 4, Max: 4, Window: 1000})
	var cur, peak atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tk, err := l.Acquire(context.Background(), "h:80")
			if err != nil {
				t.Error(err)
				return
			}
			n := cur.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			cur.Add(-1)
			tk.Release(Outcome{})
		}()
	}
	wg.Wait()
	if peak.Load() > 4 {
		t.Fatalf("peak in flight %d > limit 4", peak.Load())
	}
}

// Endpoints are independent: a saturated one does not block another.
func TestEndpointsAreIndependent(t *testing.T) {
	l := New(Config{Initial: 2, Min: 2, Max: 2})
	a1, _ := l.Acquire(context.Background(), "a:80")
	a2, _ := l.Acquire(context.Background(), "a:80")
	done := make(chan struct{})
	go func() {
		b, err := l.Acquire(context.Background(), "b:80")
		if err == nil {
			b.Release(Outcome{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("endpoint b was blocked by endpoint a")
	}
	a1.Release(Outcome{})
	a2.Release(Outcome{})
}

// A healthy endpoint that uses its whole limit grows.
func TestGrowsWhileHealthy(t *testing.T) {
	l := New(Config{Initial: 4, Min: 2, Max: 64, Window: 4})
	for round := 0; round < 20; round++ {
		var tks []*Ticket
		for i := 0; i < l.Limit("h:80"); i++ {
			tk, _ := l.Acquire(context.Background(), "h:80")
			tks = append(tks, tk)
		}
		for _, tk := range tks {
			tk.Release(Outcome{Sample: true, Latency: 10 * time.Millisecond})
		}
	}
	if got := l.Limit("h:80"); got <= 4 {
		t.Fatalf("limit did not grow on a healthy saturated endpoint: %d", got)
	}
}

// An overload error halves the limit at once.
func TestCutsOnOverload(t *testing.T) {
	l := New(Config{Initial: 40, Min: 2, Max: 64})
	tk, _ := l.Acquire(context.Background(), "h:80")
	tk.Release(Outcome{Overload: true})
	if got := l.Limit("h:80"); got != 20 {
		t.Fatalf("limit after overload = %d want 20", got)
	}
}

// Rising latency cuts the limit even without errors.
func TestCutsOnRisingLatency(t *testing.T) {
	l := New(Config{Initial: 32, Min: 2, Max: 64, Window: 4})
	feed := func(lat time.Duration) {
		for i := 0; i < 4; i++ {
			tk, _ := l.Acquire(context.Background(), "h:80")
			tk.Release(Outcome{Sample: true, Latency: lat})
		}
	}
	feed(10 * time.Millisecond) // baseline
	before := l.Limit("h:80")
	feed(100 * time.Millisecond) // 10x the baseline
	if got := l.Limit("h:80"); got >= before {
		t.Fatalf("limit did not drop on rising latency: before=%d after=%d", before, got)
	}
}

// Slow-by-design requests do not feed the signal.
func TestNonSampleLatencyIgnored(t *testing.T) {
	l := New(Config{Initial: 32, Min: 2, Max: 64, Window: 4})
	for i := 0; i < 4; i++ {
		tk, _ := l.Acquire(context.Background(), "h:80")
		tk.Release(Outcome{Sample: true, Latency: 10 * time.Millisecond})
	}
	before := l.Limit("h:80")
	for i := 0; i < 40; i++ {
		tk, _ := l.Acquire(context.Background(), "h:80")
		tk.Release(Outcome{Sample: false, Latency: 15 * time.Second})
	}
	if got := l.Limit("h:80"); got < before {
		t.Fatalf("slow-by-design requests cut the limit: before=%d after=%d", before, got)
	}
}

// A waiter whose context ends leaves the queue and does not leak a slot.
func TestCancelledWaiterDoesNotLeak(t *testing.T) {
	l := New(Config{Initial: 1, Min: 1, Max: 1})
	held, _ := l.Acquire(context.Background(), "h:80")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := l.Acquire(ctx, "h:80"); err == nil {
		t.Fatal("expected context error")
	}
	held.Release(Outcome{})
	got, err := l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	got.Release(Outcome{})
}

// Releasing twice is harmless.
func TestDoubleReleaseIsSafe(t *testing.T) {
	l := New(Config{Initial: 1, Min: 1, Max: 1})
	tk, _ := l.Acquire(context.Background(), "h:80")
	tk.Release(Outcome{})
	tk.Release(Outcome{})
	tk2, _ := l.Acquire(context.Background(), "h:80")
	done := make(chan struct{})
	go func() {
		tk3, _ := l.Acquire(context.Background(), "h:80")
		tk3.Release(Outcome{})
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("a double release created an extra slot")
	case <-time.After(50 * time.Millisecond):
	}
	tk2.Release(Outcome{})
	<-done
}

func TestNilLimiter(t *testing.T) {
	var l *Limiter
	tk, err := l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	tk.Release(Outcome{})
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestIsOverload(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{context.Canceled, false},
		{context.DeadlineExceeded, true},
		{timeoutErr{}, true},
		{errors.New("read tcp: connection reset by peer"), true},
		{errors.New("dial tcp 127.0.0.1:445: connect: connection refused"), false},
		{io.ErrUnexpectedEOF, true},
		{errors.New("tls: handshake failure"), false},
		{errors.New("could not evaluate template expressions"), false},
	}
	for _, c := range cases {
		if got := IsOverload(c.err); got != c.want {
			t.Errorf("IsOverload(%v)=%v want %v", c.err, got, c.want)
		}
	}
}

func TestIsRefused(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{context.Canceled, false},
		{context.DeadlineExceeded, false},
		{timeoutErr{}, false},
		{syscall.ECONNREFUSED, true},
		{&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, true},
		{errors.New("dial tcp 127.0.0.1:445: connect: connection refused"), true},
		{errors.New("dial tcp 10.0.0.1:80: connectex: No connection could be made because the target machine actively refused it."), true},
		{errors.New("read tcp: connection reset by peer"), false},
	}
	for _, c := range cases {
		if got := IsRefused(c.err); got != c.want {
			t.Errorf("IsRefused(%v)=%v want %v", c.err, got, c.want)
		}
	}
}

// queued reports how many callers wait on an endpoint's slot.
func queued(l *Limiter, key string) int {
	l.mu.RLock()
	e := l.endpoints[key]
	l.mu.RUnlock()
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.waiters)
}

// A caller queued for a slot is let go when the limiter is reset for the next
// scan: the endpoint it waits on is gone, so its slot would never be handed out.
func TestResetReleasesQueuedCallers(t *testing.T) {
	l := New(Config{Initial: 1, Min: 1, Max: 1})
	held, err := l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		tk, err := l.Acquire(context.Background(), "h:80")
		if err == nil {
			tk.Release(Outcome{})
		}
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for queued(l, "h:80") == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	l.Reset()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("a caller queued on the previous scan kept waiting after Reset")
	}
	held.Release(Outcome{})
}

// A refused dial on a port that never answered is a closed port, not an
// endpoint under strain: the limit must not be cut for it.
func TestRefusedDialOnClosedEndpointKeepsLimit(t *testing.T) {
	l := New(Config{Initial: 8, Min: 2, Max: 8, Window: 1000})
	refused := errors.New("dial tcp 127.0.0.1:9: connect: connection refused")
	for i := 0; i < 6; i++ {
		tk, err := l.Acquire(context.Background(), "closed:9")
		if err != nil {
			t.Fatal(err)
		}
		tk.Release(Outcome{Overload: IsOverload(refused), Refused: IsRefused(refused)})
	}
	if got := l.Limit("closed:9"); got != 8 {
		t.Fatalf("limit %d, want 8: a closed port is not an overloaded endpoint", got)
	}
}

// A refusal on an endpoint that answered before is the host dropping traffic,
// and it cuts the limit like any other overload.
func TestRefusedDialAfterAnswerShrinksLimit(t *testing.T) {
	l := New(Config{Initial: 8, Min: 2, Max: 8, Window: 1000})
	tk, err := l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	tk.Release(Outcome{Sample: true, Latency: 5 * time.Millisecond})
	refused := errors.New("dial tcp 10.0.0.1:80: connect: connection refused")
	tk, err = l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	tk.Release(Outcome{Overload: IsOverload(refused), Refused: IsRefused(refused)})
	if got := l.Limit("h:80"); got != 4 {
		t.Fatalf("limit %d, want 4: an endpoint that answered and then refused is straining", got)
	}
}

// A caller queued when the limiter is reset is admitted on the endpoint that
// replaced the retired one, so it does not run outside the limit.
func TestResetReAdmitsQueuedCaller(t *testing.T) {
	l := New(Config{Initial: 1, Min: 1, Max: 1})
	held, err := l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan *Ticket, 1)
	go func() {
		tk, err := l.Acquire(context.Background(), "h:80")
		if err == nil {
			got <- tk
		}
	}()
	deadline := time.Now().Add(time.Second)
	for queued(l, "h:80") == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	l.Reset()

	var tk *Ticket
	select {
	case tk = <-got:
	case <-time.After(time.Second):
		t.Fatal("the queued caller never returned after Reset")
	}
	l.mu.RLock()
	e := l.endpoints["h:80"]
	l.mu.RUnlock()
	if e == nil {
		t.Fatal("no endpoint for the key after Reset")
	}
	e.mu.Lock()
	inflight := e.inflight
	e.mu.Unlock()
	if inflight != 1 {
		t.Fatalf("in flight %d, want 1: the caller was let go without a slot", inflight)
	}
	tk.Release(Outcome{})
	held.Release(Outcome{})
}

// A 429 or 503 is a response: the endpoint answered, so a refusal after one is
// the host dropping traffic and cuts the limit.
func TestThrottledAnswerCountsForRefusal(t *testing.T) {
	l := New(Config{Initial: 8, Min: 2, Max: 8, Window: 1000})
	tk, err := l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	tk.Release(Outcome{Overload: true, Answered: true})
	refused := errors.New("dial tcp 10.0.0.1:80: connect: connection refused")
	tk, err = l.Acquire(context.Background(), "h:80")
	if err != nil {
		t.Fatal(err)
	}
	tk.Release(Outcome{Refused: IsRefused(refused)})
	// The 429 cuts the limit once and the refusal cuts it again: the endpoint
	// answered before it refused.
	if got := l.Limit("h:80"); got != 2 {
		t.Fatalf("limit %d, want 2: the endpoint answered before it refused", got)
	}
}
