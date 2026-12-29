// Package httpservice answers, once per scan and per host:port, whether that
// port speaks HTTP.
//
// It exists for one decision: a template that can only speak a dedicated
// non-HTTP protocol (SMB, SSH, MySQL, ...) cannot produce a finding on a port
// that answers HTTP, so running it there only costs time and sends garbage to
// the target. The answer must come from evidence, never from the scheme the
// operator typed: "http://host:22" still gets its SSH templates unless port 22
// really answers HTTP.
//
// Every failure (policy denial, refusal, timeout, TLS error, a reply that is
// not an HTTP status line) reports false, so a caller that skips work only on
// true always fails open.
package httpservice

import (
	"bytes"
	"context"
	stderrors "errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

// DefaultTimeout bounds one probe: connect, request and the first bytes of the
// reply.
const DefaultTimeout = 3 * time.Second

// Dialer opens a connection. It matches fastdialer's Dial and DialTLS.
type Dialer func(ctx context.Context, network, address string) (net.Conn, error)

// Cache memoizes probe results for one scan execution.
type Cache struct {
	executionID string
	timeout     time.Duration

	// dial and dialTLS default to the scan's fastdialer, which enforces the
	// network policy. Tests replace them.
	dial    Dialer
	dialTLS Dialer
	allowed func(hostPort string) bool

	group  singleflight.Group
	mu     sync.RWMutex
	seen   map[string]bool
	probes atomic.Uint64
}

// New returns a cache bound to the dialers and network policy of executionID.
func New(executionID string) *Cache {
	c := &Cache{
		executionID: executionID,
		timeout:     DefaultTimeout,
		seen:        make(map[string]bool),
	}
	c.allowed = func(hostPort string) bool {
		return protocolstate.IsHostAllowed(executionID, hostPort)
	}
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		d := protocolstate.GetDialersWithId(executionID)
		if d == nil || d.Fastdialer == nil {
			return nil, errNoDialer
		}
		return d.Fastdialer.Dial(ctx, network, address)
	}
	c.dialTLS = func(ctx context.Context, network, address string) (net.Conn, error) {
		d := protocolstate.GetDialersWithId(executionID)
		if d == nil || d.Fastdialer == nil {
			return nil, errNoDialer
		}
		return d.Fastdialer.DialTLS(ctx, network, address)
	}
	return c
}

type probeError string

func (e probeError) Error() string { return string(e) }

const errNoDialer = probeError("httpservice: no dialer for this execution")

// SpeaksHTTP reports whether hostPort answered an HTTP request with an HTTP
// status line. useTLS selects a TLS connection. The first call for a key
// probes; concurrent and later calls share that result. A probe that ends
// because its caller's context ended has no verdict and is not remembered: the
// scan stopped waiting, which says nothing about the port.
func (c *Cache) SpeaksHTTP(ctx context.Context, hostPort string, useTLS bool) bool {
	if c == nil || hostPort == "" {
		return false
	}
	key := hostPort
	if useTLS {
		key = "tls://" + hostPort
	}
	c.mu.RLock()
	v, ok := c.seen[key]
	c.mu.RUnlock()
	if ok {
		return v
	}
	res, _, _ := c.group.Do(key, func() (any, error) {
		// A caller that missed the cache just before another caller's probe landed
		// starts a flight of its own once that probe is gone, so without this
		// second look the two probes are not deduplicated.
		c.mu.RLock()
		cached, hit := c.seen[key]
		c.mu.RUnlock()
		if hit {
			return probeResult{speaks: cached, verdict: true}, nil
		}
		got, verdict := c.probe(ctx, hostPort, useTLS)
		if verdict {
			c.mu.Lock()
			c.seen[key] = got
			c.mu.Unlock()
		}
		return probeResult{speaks: got, verdict: verdict}, nil
	})
	shared := res.(probeResult)
	if shared.verdict {
		return shared.speaks
	}
	// The shared probe belonged to a caller that stopped waiting. This caller
	// is still live, so it probes for itself instead of taking that answer.
	if ctx.Err() != nil {
		return shared.speaks
	}
	got, verdict := c.probe(ctx, hostPort, useTLS)
	if verdict {
		c.mu.Lock()
		c.seen[key] = got
		c.mu.Unlock()
	}
	return got
}

// probeResult is one probe's answer. verdict is false when the probe never got
// an answer of its own, which is not something to hand to another caller or to
// remember.
type probeResult struct {
	speaks  bool
	verdict bool
}

// Reset forgets every probe result, so the next scan probes again.
func (c *Cache) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.seen = make(map[string]bool)
	c.mu.Unlock()
}

// Probes returns how many network probes were sent (tests and stats).
func (c *Cache) Probes() uint64 {
	if c == nil {
		return 0
	}
	return c.probes.Load()
}

// probe sends one HEAD request. The boolean verdict is false when the probe
// never got an answer of its own, such as a dialer that is not attached yet or
// a caller that stopped waiting: only a verdict is worth remembering.
func (c *Cache) probe(ctx context.Context, hostPort string, useTLS bool) (speaks bool, verdict bool) {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" {
		return false, true
	}
	if c.allowed != nil && !c.allowed(hostPort) {
		return false, true
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()

	dial := c.dial
	if useTLS {
		dial = c.dialTLS
	}
	if dial == nil {
		return false, false
	}
	c.probes.Add(1)
	conn, err := dial(ctx, "tcp", hostPort)
	if err != nil {
		// A dialer that is not attached to the execution yet says nothing about
		// the port either.
		return false, callerStillLive(parent) && !stderrors.Is(err, errNoDialer)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	req := "HEAD / HTTP/1.0\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return false, callerStillLive(parent)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false, callerStillLive(parent)
	}
	return isHTTPStatusLine(buf), true
}

// callerStillLive reports whether a failed probe says something about the port
// rather than about its caller. A probe bounded by the caller's deadline fails
// at the same moment the context's timer fires, so the deadline is checked
// against the clock as well as the context: a probe that ran out of its own
// timeout still has a verdict, and one that ended with its caller has none.
func callerStillLive(parent context.Context) bool {
	if parent.Err() != nil {
		return false
	}
	if deadline, ok := parent.Deadline(); ok && !time.Now().Before(deadline) {
		return false
	}
	return true
}

// isHTTPStatusLine reports whether b starts like an HTTP/1.x status line.
func isHTTPStatusLine(b []byte) bool {
	return bytes.HasPrefix(b, []byte("HTTP/1."))
}
