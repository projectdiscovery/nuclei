package net

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

// MaxRaceConnections bounds the number of parallel connections Race opens.
const MaxRaceConnections = 100

// raceHook observes Race events in tests: "head" after a connection sent
// the bytes before the release, "release" right before it sends the rest.
var raceHook func(event string, index int)

type (
	// RaceOptions configures Race. Every field is optional.
	RaceOptions struct {
		// Count opens this many connections when a single payload is given.
		Count int
		// Mode is "last-byte" (default): every payload except its last byte
		// is sent first, then all last bytes are released together. With
		// "simultaneous" whole payloads are released together once every
		// connection is open.
		Mode string
		// TLS wraps each connection in TLS (certificates are not verified).
		TLS bool
		// ReadSize is the most bytes read for each response (default 65536).
		ReadSize int
		// TimeoutMs bounds connecting and reading each response (default: the scan's TCP timeout).
		TimeoutMs int
		// IdleMs stops reading a response once no more data arrived for
		// this long after the first bytes (default 300). Servers that keep
		// connections open (HTTP keep-alive, Redis) would otherwise be read
		// until the timeout. Set -1 to read until the server closes.
		IdleMs int
	}

	// RaceResult is the outcome of one connection opened by Race.
	RaceResult struct {
		// Index is the position of the payload (or connection) this result belongs to.
		Index int
		// Data is the response received, empty when none.
		Data jsutils.Uint8Array
		// Error describes a connection, send or read failure; empty on success.
		Error string
		// SentMs is when the final bytes were written, in ms after the release.
		SentMs float64
		// FirstByteMs is when the first response byte arrived, in ms after the release (-1 when none).
		FirstByteMs float64
	}

	raceConn struct {
		mu        sync.Mutex
		conn      net.Conn
		payload   []byte
		err       error
		data      []byte
		sent      time.Duration
		firstByte time.Duration
	}
)

// Race sends payloads over parallel connections so they reach the server at
// nearly the same time, for race condition checks. By default every payload
// except its last byte is sent first and all last bytes are released
// together (last-byte synchronization). Connection failures are reported in
// each result instead of failing the call.
// @example
// ```javascript
// const net = require('nuclei/net');
// const req = 'POST /api/redeem HTTP/1.1\r\nHost: acme.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n';
// const results = net.Race('tcp', 'acme.com:443', [req], { Count: 20, TLS: true });
// const accepted = results.filter(r => bytes.ToString(r.Data).includes('200 OK')).length;
// ```
func Race(ctx context.Context, protocol, address string, payloads []jsutils.BytesLike, options ...RaceOptions) ([]RaceResult, error) {
	if protocol != "tcp" {
		return nil, fmt.Errorf("race supports tcp only (got %q)", protocol)
	}
	if len(options) > 1 {
		return nil, fmt.Errorf("expected at most one options object, got %d", len(options))
	}
	var opts RaceOptions
	if len(options) == 1 {
		opts = options[0]
	}
	if len(payloads) == 0 {
		return nil, fmt.Errorf("race needs at least one payload")
	}
	raw := make([][]byte, len(payloads))
	for i, p := range payloads {
		b, err := jsutils.ToBytes(p)
		if err != nil {
			return nil, fmt.Errorf("payload %d: %w", i, err)
		}
		raw[i] = b
	}
	count := len(raw)
	if opts.Count > 0 {
		if len(raw) > 1 && opts.Count != len(raw) {
			return nil, fmt.Errorf("count (%d) must match the number of payloads (%d) or be used with a single payload", opts.Count, len(raw))
		}
		count = opts.Count
	}
	if count > MaxRaceConnections {
		return nil, fmt.Errorf("race opens at most %d connections (got %d)", MaxRaceConnections, count)
	}
	lastByte := true
	switch opts.Mode {
	case "", "last-byte":
	case "simultaneous":
		lastByte = false
	default:
		return nil, fmt.Errorf("unknown race mode %q (expected last-byte or simultaneous)", opts.Mode)
	}
	readSize := opts.ReadSize
	if readSize == 0 {
		readSize = 65536
	}
	if err := jsutils.CheckAllocation(int64(readSize), "read size"); err != nil {
		return nil, err
	}
	timeout := getTimeoutFromContext(ctx)
	if opts.TimeoutMs > 0 {
		timeout = time.Duration(opts.TimeoutMs) * time.Millisecond
	}
	idle := 300 * time.Millisecond
	switch {
	case opts.IdleMs < 0:
		idle = 0
	case opts.IdleMs > 0:
		idle = time.Duration(opts.IdleMs) * time.Millisecond
	}

	conns := make([]*raceConn, count)
	for i := range conns {
		conns[i] = &raceConn{payload: raw[min(i, len(raw)-1)], firstByte: -1}
	}
	// close every connection if the script ends while the race runs
	stop := context.AfterFunc(ctx, func() {
		for _, c := range conns {
			c.close()
		}
	})
	defer stop()

	// open all connections and send all but the final bytes
	var prepared sync.WaitGroup
	release := make(chan struct{})
	var started time.Time
	var finished sync.WaitGroup
	for i, c := range conns {
		prepared.Add(1)
		finished.Add(1)
		go func(i int, c *raceConn) {
			defer finished.Done()
			var head, tail []byte
			if lastByte && len(c.payload) > 1 {
				head, tail = c.payload[:len(c.payload)-1], c.payload[len(c.payload)-1:]
			} else {
				tail = c.payload
			}
			c.err = c.prepare(ctx, protocol, address, opts.TLS, timeout, head)
			if raceHook != nil && c.err == nil {
				raceHook("head", i)
			}
			prepared.Done()
			<-release
			if c.err != nil {
				return
			}
			if raceHook != nil {
				raceHook("release", i)
			}
			c.finish(tail, started, timeout, idle, readSize)
		}(i, c)
	}
	prepared.Wait()
	started = time.Now()
	close(release)
	finished.Wait()

	results := make([]RaceResult, count)
	for i, c := range conns {
		c.close()
		data, err := jsutils.BytesToValue(ctx, c.data)
		if err != nil {
			return nil, err
		}
		results[i] = RaceResult{
			Index:       i,
			Data:        data,
			SentMs:      ms(c.sent),
			FirstByteMs: ms(c.firstByte),
		}
		if c.err != nil {
			results[i].Error = c.err.Error()
		}
	}
	return results, nil
}

// prepare connects and writes the bytes sent before the release.
func (c *raceConn) prepare(ctx context.Context, protocol, address string, useTLS bool, timeout time.Duration, head []byte) error {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := Dial(dialCtx, protocol, address)
	if err != nil {
		return err
	}
	if useTLS {
		config, err := buildTLSConfig(dialTargetHost(address), nil)
		if err != nil {
			_ = conn.Close()
			return err
		}
		tlsConn := tls.Client(conn, config)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("TLS handshake failed: %w", err)
		}
		conn = tlsConn
	}
	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		// cancelled before the connection was published: the cancellation
		// callback has already run and would not close it
		c.mu.Unlock()
		_ = conn.Close()
		return err
	}
	c.conn = conn
	c.mu.Unlock()
	if len(head) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(head); err != nil {
			return err
		}
	}
	return nil
}

// finish writes the released bytes and reads the response.
func (c *raceConn) finish(tail []byte, started time.Time, timeout, idle time.Duration, readSize int) {
	deadline := time.Now().Add(timeout)
	_ = c.conn.SetDeadline(deadline)
	if _, err := c.conn.Write(tail); err != nil {
		c.err = err
		return
	}
	c.sent = time.Since(started)
	buf := make([]byte, readChunkSize)
	for len(c.data) < readSize {
		if idle > 0 && len(c.data) > 0 {
			// the response has started: stop once it pauses
			_ = c.conn.SetReadDeadline(minTime(deadline, time.Now().Add(idle)))
		}
		n, err := c.conn.Read(buf[:min(len(buf), readSize-len(c.data))])
		if n > 0 {
			if c.firstByte < 0 {
				c.firstByte = time.Since(started)
			}
			c.data = append(c.data, buf[:n]...)
		}
		if err != nil {
			// a clean end of stream is not an error; a reset is
			if !isEOF(err) && (!isTimeout(err) || len(c.data) == 0) {
				c.err = err
			}
			return
		}
	}
}

func (c *raceConn) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func ms(d time.Duration) float64 {
	if d < 0 {
		return -1
	}
	return float64(d.Nanoseconds()) / 1e6
}
