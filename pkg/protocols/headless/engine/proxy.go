package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// headlessProxy is a local loopback HTTP/CONNECT proxy that intercepts
// and enforces network policy on all network traffic initiated by the headless browser,
// including WebSocket handshakes (which bypass CDP request blocking in Chromium).
type headlessProxy struct {
	listener  net.Listener
	options   *types.Options
	closed    chan struct{}
	closeOnce sync.Once

	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
}

// newHeadlessProxy creates and starts a loopback HTTP/CONNECT proxy for headless Chrome.
func newHeadlessProxy(options *types.Options) (*headlessProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("could not start headless proxy listener: %w", err)
	}

	p := &headlessProxy{
		listener: ln,
		options:  options,
		closed:   make(chan struct{}),
		conns:    make(map[net.Conn]struct{}),
	}

	go p.serve()

	return p, nil
}

// Addr returns the listening address of the proxy (e.g. "127.0.0.1:54321").
func (p *headlessProxy) Addr() string {
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// Close terminates the proxy listener.
func (p *headlessProxy) Close() error {
	var err error
	p.closeOnce.Do(func() {
		close(p.closed)
		if p.listener != nil {
			err = p.listener.Close()
		}
		// Tear down tunnels and keep-alive connections that are still open so
		// their goroutines and sockets do not outlive the browser.
		p.connsMu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.connsMu.Unlock()
	})
	return err
}

// track registers a connection so Close can tear it down. It reports false when
// the proxy is already closed, in which case the connection is closed.
func (p *headlessProxy) track(c net.Conn) bool {
	p.connsMu.Lock()
	defer p.connsMu.Unlock()
	select {
	case <-p.closed:
		_ = c.Close()
		return false
	default:
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *headlessProxy) untrack(c net.Conn) {
	p.connsMu.Lock()
	delete(p.conns, c)
	p.connsMu.Unlock()
}

func (p *headlessProxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
				return
			}
		}
		go p.handleConn(conn)
	}
}

// proxyIdleTimeout bounds how long a kept-alive client connection may wait for
// its next request.
const proxyIdleTimeout = 2 * time.Minute

// hostAllowed applies the network policy to a request host.
func (p *headlessProxy) hostAllowed(host string) bool {
	executionId := ""
	if p.options != nil {
		executionId = p.options.ExecutionId
	}
	h := host
	if splitH, _, err := net.SplitHostPort(host); err == nil {
		h = splitH
	}
	canonH := protocolstate.CanonicalizeHost(h)
	return protocolstate.IsHostAllowed(executionId, host) && protocolstate.IsHostAllowed(executionId, canonH)
}

// upstreamConn is the connection to the origin of the plain HTTP requests of
// one client connection. It is reused while the host stays the same.
type upstreamConn struct {
	owner  *headlessProxy
	mu     sync.Mutex
	host   string
	conn   net.Conn
	reader *bufio.Reader
}

// responseByteCounter counts the bytes read from an upstream connection
// since resetResponseBytes, so a failed response read can tell whether any
// part of the answer arrived. Only a failure before the first byte is a
// stale connection; after that the origin processed the request.
type responseByteCounter struct {
	net.Conn
	read int
}

func (c *responseByteCounter) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read += n
	return n, err
}

// resetResponseBytes starts the count for one request/response exchange.
func resetResponseBytes(conn net.Conn) {
	if c, ok := conn.(*responseByteCounter); ok {
		c.read = 0
	}
}

// responseBytesRead reports the bytes read since resetResponseBytes, or -1
// when conn does not count, which must not be treated as replayable.
func responseBytesRead(conn net.Conn) int {
	if c, ok := conn.(*responseByteCounter); ok {
		return c.read
	}
	return -1
}

// close tears the upstream connection down. It is safe to call more than once
// and from the client-gone watcher while a response is still pending.
func (u *upstreamConn) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn != nil {
		if u.owner != nil {
			u.owner.untrack(u.conn)
		}
		_ = u.conn.Close()
		u.conn = nil
		u.reader = nil
		u.host = ""
	}
}

func (p *headlessProxy) handleConn(clientConn net.Conn) {
	if !p.track(clientConn) {
		return
	}
	stream := &clientStream{conn: clientConn}
	reader := bufio.NewReader(stream)
	defer func() {
		p.untrack(clientConn)
		if stream.held != nil || reader.Buffered() > 0 {
			lingerClose(clientConn)
		}
		_ = clientConn.Close()
	}()

	upstream := &upstreamConn{owner: p}
	defer upstream.close()

	// A browser sends many requests, often for different hosts, over one proxy
	// connection. Every request is checked against the network policy and goes
	// to its own host.
	for first := true; ; first = false {
		if !first {
			_ = clientConn.SetReadDeadline(time.Now().Add(proxyIdleTimeout))
		}
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Time{})

		host := req.Host
		if host == "" {
			host = req.URL.Host
		}

		// Validate host against network policy
		if !p.hostAllowed(host) {
			if req.Method == http.MethodConnect {
				_, _ = clientConn.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
			} else {
				resp := &http.Response{
					StatusCode: http.StatusForbidden,
					Status:     "403 Forbidden",
					Proto:      "HTTP/1.1",
					ProtoMajor: 1,
					ProtoMinor: 1,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("Blocked by network policy")),
					Close:      true,
				}
				_ = resp.Write(clientConn)
			}
			return
		}

		// Handle CONNECT tunnel (for HTTPS and WebSocket handshakes).
		// Keep the buffered reader: the client hello is often already in it.
		if req.Method == http.MethodConnect {
			p.handleConnect(clientConn, reader, host)
			return
		}

		// Handle standard HTTP requests
		if !p.handleHTTP(clientConn, reader, stream, req, host, upstream) {
			return
		}
	}
}

func (p *headlessProxy) dialTarget(target string) (net.Conn, error) {
	host := target
	port := "80"
	if h, pt, err := net.SplitHostPort(target); err == nil {
		host = h
		port = pt
	}
	canonHost := protocolstate.CanonicalizeHost(host)

	executionId := ""
	if p.options != nil {
		executionId = p.options.ExecutionId
	}

	if !protocolstate.IsHostAllowed(executionId, host) || !protocolstate.IsHostAllowed(executionId, canonHost) {
		return nil, fmt.Errorf("target %s blocked by network policy", target)
	}

	// Dial an address that was just checked. A later lookup of the name can
	// return a different, excluded address. A resolution failure refuses the
	// dial instead of connecting to whatever the name means a moment later.
	dialHost := canonHost
	if net.ParseIP(canonHost) == nil {
		ips, err := net.LookupIP(canonHost)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", canonHost, err)
		}
		var chosen net.IP
		for _, resolvedIP := range ips {
			canonIP := protocolstate.CanonicalizeHost(resolvedIP.String())
			if !protocolstate.IsHostAllowed(executionId, canonIP) {
				return nil, fmt.Errorf("target %s resolves to blocked IP %s", target, canonIP)
			}
			if chosen == nil {
				chosen = resolvedIP
			}
		}
		if chosen == nil {
			return nil, fmt.Errorf("resolve %s: no addresses", canonHost)
		}
		dialHost = chosen.String()
	}

	dialAddr := net.JoinHostPort(dialHost, port)

	// If upstream proxy is configured, route through it after validation
	if p.options != nil && p.options.AliveHttpProxy != "" {
		proxyURL, err := url.Parse(p.options.AliveHttpProxy)
		if err == nil {
			return dialThroughUpstreamProxy(proxyURL.Host, dialAddr)
		}
	}

	// Use fastdialer if available for network policy compliance and DNS caching
	if dialer := protocolstate.GetDialersWithId(executionId); dialer != nil && dialer.Fastdialer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return dialer.Fastdialer.Dial(ctx, "tcp", dialAddr)
	}

	return net.DialTimeout("tcp", dialAddr, 10*time.Second)
}

// upstreamProxyTimeout bounds dialing the upstream proxy and its answer to CONNECT.
var upstreamProxyTimeout = 10 * time.Second

// bufferedConn serves bytes the CONNECT response parser already read ahead
// before reading from the connection itself.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

// dialThroughUpstreamProxy opens a CONNECT tunnel to dialAddr through the
// proxy at proxyHost. The whole handshake runs under one deadline, so a proxy
// that accepts the connection and never answers can't hold the caller forever,
// and bytes the destination sent right behind the 200 response are kept.
func dialThroughUpstreamProxy(proxyHost, dialAddr string) (net.Conn, error) {
	proxyConn, err := net.DialTimeout("tcp", proxyHost, upstreamProxyTimeout)
	if err != nil {
		return nil, err
	}
	_ = proxyConn.SetDeadline(time.Now().Add(upstreamProxyTimeout))

	// CONNECT through upstream proxy with canonical address
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dialAddr, dialAddr)
	if _, err := proxyConn.Write([]byte(connectReq)); err != nil {
		_ = proxyConn.Close()
		return nil, err
	}
	reader := bufio.NewReader(proxyConn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = proxyConn.Close()
		return nil, err
	}
	// RFC 9110 section 9.3.6: any 2xx response means the tunnel is open.
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_ = resp.Body.Close()
		_ = proxyConn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT returned %d", resp.StatusCode)
	}
	// the tunnel is open, the deadline only covered the handshake
	_ = proxyConn.SetDeadline(time.Time{})
	if reader.Buffered() == 0 {
		return proxyConn, nil
	}
	return &bufferedConn{Conn: proxyConn, reader: reader}, nil
}

func (p *headlessProxy) handleConnect(clientConn net.Conn, clientReader *bufio.Reader, target string) {
	destConn, err := p.dialTarget(target)
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	if !p.track(destConn) {
		return
	}
	defer func() {
		p.untrack(destConn)
		_ = destConn.Close()
	}()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	// Tunnel traffic bidirectionally. clientReader carries bytes already
	// read with the CONNECT request. One direction ending is enough to
	// tear the tunnel down.
	p.tunnel(clientConn, clientReader, destConn, destConn)
}

// Bounds for lingerClose.
const (
	proxyLingerTimeout  = 2 * time.Second
	proxyLingerMaxBytes = 4 << 20
)

// lingerClose ends a client connection that still has unread input. Closing a
// socket with unread bytes makes the OS send a reset, which can destroy a
// response the client has not read yet (Windows drops it outright). Half-close
// first so the response and a FIN are delivered, then discard what the client
// still sends for a bounded time and size; the caller closes the connection.
func lingerClose(conn net.Conn) {
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok || cw.CloseWrite() != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(proxyLingerTimeout))
	_, _ = io.CopyN(io.Discard, conn, proxyLingerMaxBytes)
}

// proxyClientGonePoll bounds how often the client-gone watcher wakes so a
// stop takes effect while an origin response is pending.
const proxyClientGonePoll = 25 * time.Millisecond

// maxHeldClientBytes bounds the pipelined bytes the proxy holds aside for a
// client while it waits for an origin response. Past it the proxy stops
// reading the client, so TCP back-pressure slows a client that pipelines
// without limit, and its response stays intact.
const maxHeldClientBytes = 1 << 20

// clientStream is the reader under the connection's one bufio.Reader. The
// client-gone watcher and the replay guard read the socket through poll;
// bytes they pick up wait in held and reach the keep-alive loop, or the
// upgraded tunnel, ahead of anything newer. Only one goroutine uses it at a
// time: the watcher is always stopped before the connection loop reads.
type clientStream struct {
	conn net.Conn
	held []byte
}

func (c *clientStream) Read(p []byte) (int, error) {
	if len(c.held) > 0 {
		n := copy(p, c.held)
		c.held = c.held[n:]
		if len(c.held) == 0 {
			c.held = nil
		}
		return n, nil
	}
	return c.conn.Read(p)
}

// clientBytesHeldHook is a test seam: when set, it is told the number of held
// bytes each time a poll keeps client bytes. It is nil outside tests.
var clientBytesHeldHook atomic.Pointer[func(held int)]

type clientState int

const (
	// clientPresent: the socket is open (idle, or more bytes arrived).
	clientPresent clientState = iota
	// clientGone: the socket reported EOF or an error.
	clientGone
	// clientUnknown: the held-byte bound was reached, so the socket is not read.
	clientUnknown
)

// poll reads the socket for up to proxyClientGonePoll. Bytes that arrive are
// kept in held, never discarded, and do not end the poll early: a close can
// sit right behind them, so the poll keeps reading until the budget is spent
// (client present), the socket reports EOF or an error (gone), or the
// held-byte bound is reached (unknown). A short future deadline is required:
// an already-expired one reports a timeout even when a close is pending.
func (c *clientStream) poll() clientState {
	deadline := time.Now().Add(proxyClientGonePoll)
	_ = c.conn.SetReadDeadline(deadline)
	for {
		room := maxHeldClientBytes - len(c.held)
		if room <= 0 {
			return clientUnknown
		}
		buf := make([]byte, min(room, 4096))
		n, err := c.conn.Read(buf)
		c.held = append(c.held, buf[:n]...)
		if n > 0 {
			if hook := clientBytesHeldHook.Load(); hook != nil {
				(*hook)(len(c.held))
			}
		}
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return clientPresent
			}
			return clientGone
		}
	}
}

// watchClientGone closes the upstream connection when the client goes away
// while its response is still pending. A cancelled navigation or a closed
// page drops the connection to the proxy; without the propagation the origin
// never sees the request end, and the connection, its goroutine and the
// origin handler outlive the browser until proxy.Close. The watcher reads the
// socket past whatever the connection's bufio.Reader holds, so pipelined
// bytes do not hide a disconnect. The returned stop waits for the watcher,
// clears its poll deadline so a tunnel or the keep-alive loop does not
// inherit it, and reports whether the client left.
func watchClientGone(client *clientStream, upstream *upstreamConn) (stop func() bool) {
	stopCh := make(chan struct{})
	done := make(chan struct{})
	gone := false
	go func() {
		defer close(done)
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			switch client.poll() {
			case clientGone:
				// Nobody consumes the origin's answer.
				gone = true
				upstream.close()
				return
			case clientUnknown:
				// Held-byte bound reached: a live client's response must
				// not be cut, and the socket cannot be read further.
				select {
				case <-stopCh:
					return
				case <-time.After(proxyClientGonePoll):
				}
			}
		}
	}()
	return func() bool {
		close(stopCh)
		<-done
		_ = client.conn.SetReadDeadline(time.Time{})
		return gone
	}
}

// plainHTTPAddress returns host with port 80 when it carries no port. A bare
// IPv6 literal such as "[::1]" contains colons but has no port either.
func plainHTTPAddress(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), "80")
}

// dialUpstream connects upstream to destHost and tracks the connection.
func (p *headlessProxy) dialUpstream(destHost string, upstream *upstreamConn) error {
	destConn, err := p.dialTarget(destHost)
	if err != nil {
		return err
	}
	counted := &responseByteCounter{Conn: destConn}
	if !p.track(counted) {
		return fmt.Errorf("proxy is closed")
	}
	upstream.conn = counted
	upstream.reader = bufio.NewReader(counted)
	upstream.host = destHost
	return nil
}

// replayableRequest reports whether a request that failed before any response
// bytes arrived may be sent again on a fresh connection: idempotent methods
// with no body. The origin may already have processed anything else.
func replayableRequest(req *http.Request) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
	default:
		return false
	}
	return req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0
}

// clientStillThere polls the client before a replay is written. The
// replacement dial can wait on DNS, TCP or an upstream CONNECT with no
// watcher running; a request sent after the client left has no reader. Only
// a positive answer allows the replay: an unreadable socket (held-byte bound
// reached) is not proof the client stayed. On refusal the upstream closes.
func (p *headlessProxy) clientStillThere(client *clientStream, upstream *upstreamConn) bool {
	if client.poll() == clientPresent {
		return true
	}
	upstream.close()
	return false
}

// handleHTTP forwards one plain HTTP request and relays its response. It
// reports whether the client connection can carry another request.
func (p *headlessProxy) handleHTTP(clientConn net.Conn, clientReader *bufio.Reader, client *clientStream, req *http.Request, host string, upstream *upstreamConn) bool {
	destHost := plainHTTPAddress(host)

	if upstream.conn != nil && upstream.host != destHost {
		upstream.close()
	}
	reused := upstream.conn != nil
	if !reused {
		if err := p.dialUpstream(destHost, upstream); err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
			return false
		}
	}

	// These headers are meant for this proxy, not for the origin
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	isUpgrade := strings.EqualFold(req.Header.Get("Connection"), "upgrade") || req.Header.Get("Upgrade") != ""

	// A connection the origin closed while idle answers the write or the read
	// with EOF. Replay the request on a fresh connection once, but only when
	// it cannot have reached the origin.
	replayable := reused && replayableRequest(req)

	// Capture the endpoints before the watcher starts; once it runs, only its
	// close may touch them.
	upConn, upReader := upstream.conn, upstream.reader
	if werr := req.Write(upConn); werr != nil {
		upstream.close()
		if !replayable {
			return false
		}
		// The one replay is spent on this fresh connection: a read failure
		// on it must not start a third one.
		replayable = false
		if derr := p.dialUpstream(destHost, upstream); derr != nil {
			return false
		}
		if !p.clientStillThere(client, upstream) {
			return false
		}
		upConn, upReader = upstream.conn, upstream.reader
		if werr := req.Write(upConn); werr != nil {
			upstream.close()
			return false
		}
	}
	resetResponseBytes(upConn)

	// While the origin answer is pending, the client leaving (a cancelled
	// navigation, a closed page) must tear the upstream request down with it.
	stopWatching := watchClientGone(client, upstream)

	resp, err := http.ReadResponse(upReader, req)
	if err != nil && replayable && responseBytesRead(upConn) == 0 {
		// Nothing of the answer arrived: the stale reused connection. Once
		// any response byte was read, a truncated or malformed answer means
		// the origin processed the request, so it must not be sent again.
		clientLeft := stopWatching()
		upstream.close()
		if clientLeft {
			// The client left while the answer was pending: nobody
			// consumes a replayed response, so do not send it again.
			return false
		}
		if derr := p.dialUpstream(destHost, upstream); derr != nil {
			return false
		}
		if !p.clientStillThere(client, upstream) {
			return false
		}
		upConn, upReader = upstream.conn, upstream.reader
		if werr := req.Write(upConn); werr != nil {
			upstream.close()
			return false
		}
		resetResponseBytes(upConn)
		stopWatching = watchClientGone(client, upstream)
		resp, err = http.ReadResponse(upReader, req)
	}

	if isUpgrade {
		// Not a request/response exchange anymore after the handshake: tunnel the
		// rest, bytes already buffered on both sides included. Informational
		// responses such as 103 Early Hints can precede the 101 and go to the
		// client first.
		for err == nil && resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			if werr := resp.Write(clientConn); werr != nil {
				stopWatching()
				upstream.close()
				return false
			}
			resp, err = http.ReadResponse(upReader, req)
		}
		if err != nil {
			stopWatching()
			upstream.close()
			return false
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			// A refused upgrade is an ordinary response: relay it with the
			// watcher still up, so a client leaving while the body stalls
			// tears the origin connection down like any other response.
			_ = resp.Write(clientConn)
			_ = resp.Body.Close()
			stopWatching()
			upstream.close()
			return false
		}
		// The tunnel takes over both directions; the watcher leaves the
		// shared client reader first.
		stopWatching()
		if err := resp.Write(clientConn); err != nil {
			upstream.close()
			return false
		}
		// The watcher can have torn the upstream down when the client
		// half-closed while the 101 was in flight.
		upstream.mu.Lock()
		upConn, upDestReader := upstream.conn, upstream.reader
		upstream.mu.Unlock()
		if upConn == nil || upDestReader == nil {
			return false
		}
		p.tunnel(clientConn, clientReader, upConn, upDestReader)
		upstream.close()
		return false
	}

	// interim responses such as 100 Continue come before the final one: pass them
	// on, or the final response would be read as the answer to the next request
	for err == nil && resp.StatusCode >= 100 && resp.StatusCode < 200 {
		if werr := resp.Write(clientConn); werr != nil {
			stopWatching()
			upstream.close()
			return false
		}
		resp, err = http.ReadResponse(upReader, req)
	}
	if err != nil {
		stopWatching()
		upstream.close()
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return false
	}
	keepAlive := !req.Close && !resp.Close
	// The watcher stays up while the body is written: a stalled origin body
	// must not outlive a client that already left.
	werr := resp.Write(clientConn)
	_ = resp.Body.Close()
	stopWatching()
	if werr != nil {
		upstream.close()
		return false
	}
	if !keepAlive {
		upstream.close()
	}
	return keepAlive
}

// tunnel copies bytes both ways until one side ends, then closes both.
func (p *headlessProxy) tunnel(clientConn net.Conn, clientReader *bufio.Reader, destConn net.Conn, destReader io.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(destConn, clientReader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, destReader)
		done <- struct{}{}
	}()
	<-done
	// closing both ends unblocks the other copy
	_ = destConn.Close()
	_ = clientConn.Close()
	<-done
}
