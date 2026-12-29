package httpservice

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testCache() *Cache {
	d := &net.Dialer{}
	return &Cache{
		timeout: time.Second,
		seen:    make(map[string]bool),
		allowed: func(string) bool { return true },
		dial:    d.DialContext,
		dialTLS: d.DialContext, // TLS is not exercised in these tests
	}
}

func TestSpeaksHTTPOnHTTPServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := testCache()
	if !c.SpeaksHTTP(context.Background(), srv.Listener.Addr().String(), false) {
		t.Fatal("an HTTP server must be reported as HTTP")
	}
}

// A service that sends its own banner (SSH, SMTP, FTP, ...) is not HTTP.
func TestBannerServiceIsNotHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = conn.Close()
		}
	}()
	c := testCache()
	if c.SpeaksHTTP(context.Background(), ln.Addr().String(), false) {
		t.Fatal("an SSH banner must not be reported as HTTP")
	}
}

// A service that never answers must not be reported as HTTP (fail open), and
// the probe must respect its timeout.
func TestSilentServiceFailsOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn) // hold it open, never answer
			mu.Unlock()
		}
	}()
	c := testCache()
	c.timeout = 200 * time.Millisecond
	start := time.Now()
	if c.SpeaksHTTP(context.Background(), ln.Addr().String(), false) {
		t.Fatal("a silent service must not be reported as HTTP")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the probe did not respect its timeout")
	}
	mu.Lock()
	for _, c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
}

func TestClosedPortFailsOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	if testCache().SpeaksHTTP(context.Background(), addr, false) {
		t.Fatal("a closed port must not be reported as HTTP")
	}
}

// The network policy is checked before any dial.
func TestPolicyDenialFailsOpenWithoutDialing(t *testing.T) {
	c := testCache()
	c.allowed = func(string) bool { return false }
	dialed := false
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = true
		return nil, errNoDialer
	}
	if c.SpeaksHTTP(context.Background(), "127.0.0.1:1", false) {
		t.Fatal("a denied host must not be reported as HTTP")
	}
	if dialed {
		t.Fatal("a denied host must not be dialed")
	}
}

// One probe per host:port, however many templates ask concurrently.
func TestProbeIsMemoized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := testCache()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !c.SpeaksHTTP(context.Background(), srv.Listener.Addr().String(), false) {
				t.Error("expected HTTP")
			}
		}()
	}
	wg.Wait()
	if got := c.Probes(); got != 1 {
		t.Fatalf("probes=%d want 1", got)
	}
}

func TestNilCache(t *testing.T) {
	var c *Cache
	if c.SpeaksHTTP(context.Background(), "127.0.0.1:80", false) {
		t.Fatal("a nil cache must report false")
	}
}

func TestResetForgetsResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := testCache()
	addr := srv.Listener.Addr().String()
	c.SpeaksHTTP(context.Background(), addr, false)
	c.Reset()
	c.SpeaksHTTP(context.Background(), addr, false)
	if got := c.Probes(); got != 2 {
		t.Fatalf("after Reset the next call must probe again: probes=%d", got)
	}
}

// A probe that ends because its caller stopped waiting says nothing about the
// port, so it must not be remembered as "not HTTP" for the rest of the scan.
func TestCanceledProbeIsNotRemembered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	c := testCache()
	c.timeout = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if c.SpeaksHTTP(ctx, addr, false) {
		t.Fatal("a probe whose caller had stopped waiting reported HTTP")
	}
	if !c.SpeaksHTTP(context.Background(), addr, false) {
		t.Fatal("a canceled probe was remembered as a verdict")
	}
}

// A probe that got an answer keeps it: the next call for the port must not
// probe again.
func TestAnswerIsRemembered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	c := testCache()
	if !c.SpeaksHTTP(context.Background(), addr, false) {
		t.Fatal("an HTTP server must be reported as HTTP")
	}
	before := c.Probes()
	if !c.SpeaksHTTP(context.Background(), addr, false) {
		t.Fatal("the remembered answer changed")
	}
	if got := c.Probes(); got != before {
		t.Fatalf("probes %d, want %d: a remembered answer was probed again", got, before)
	}
}

// A dialer that is not attached to the execution is not a verdict about the
// port: the probe runs again once one is.
func TestNoDialerIsNotAVerdict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	c := testCache()
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errNoDialer
	}
	if c.SpeaksHTTP(context.Background(), addr, false) {
		t.Fatal("a probe with no dialer reported HTTP")
	}
	c.dial = (&net.Dialer{}).DialContext
	if !c.SpeaksHTTP(context.Background(), addr, false) {
		t.Fatal("a probe with no dialer was remembered as a verdict")
	}
}

// A live caller does not take the answer of a probe that belonged to a caller
// which stopped waiting.
func TestLiveCallerProbesAfterCanceledCaller(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	c := testCache()
	c.timeout = 200 * time.Millisecond
	realDial := (&net.Dialer{}).DialContext
	var calls atomic.Int32
	blocked := make(chan struct{})
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			close(blocked)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return realDial(ctx, network, address)
	}

	ctx, cancel := context.WithCancel(context.Background())
	firstDone := make(chan bool, 1)
	go func() { firstDone <- c.SpeaksHTTP(ctx, addr, false) }()
	<-blocked

	liveDone := make(chan bool, 1)
	go func() { liveDone <- c.SpeaksHTTP(context.Background(), addr, false) }()
	time.Sleep(20 * time.Millisecond) // let the live caller join the shared probe
	cancel()
	<-firstDone

	select {
	case got := <-liveDone:
		if !got {
			t.Fatal("a live caller took a canceled probe's answer")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the live caller never returned")
	}
}

// staleDeadlineCtx has a deadline that has passed while Err still reports nil,
// which is the window between the deadline passing and the context's timer
// firing.
type staleDeadlineCtx struct {
	context.Context
	deadline time.Time
}

func (c staleDeadlineCtx) Deadline() (time.Time, bool) { return c.deadline, true }
func (c staleDeadlineCtx) Err() error                  { return nil }

// A probe that fails at its caller's deadline is not a verdict about the port,
// even before the context's own timer has fired.
func TestCallerStillLiveAtItsDeadline(t *testing.T) {
	if callerStillLive(staleDeadlineCtx{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}) {
		t.Fatal("a caller past its deadline was reported as live")
	}
	if !callerStillLive(staleDeadlineCtx{Context: context.Background(), deadline: time.Now().Add(time.Minute)}) {
		t.Fatal("a caller inside its deadline was reported as gone")
	}
	if !callerStillLive(context.Background()) {
		t.Fatal("a caller with no deadline was reported as gone")
	}
}
