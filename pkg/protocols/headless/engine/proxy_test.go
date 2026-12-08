package engine

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

func TestHeadlessProxy_BlocksExcludedHosts(t *testing.T) {
	// 1. Setup blocked TCP server
	blockedLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() {
		_ = blockedLn.Close()
	}()

	var blockedHits atomic.Int32
	go func() {
		for {
			conn, err := blockedLn.Accept()
			if err != nil {
				return
			}
			blockedHits.Add(1)
			_ = conn.Close()
		}
	}()

	blockedPort := blockedLn.Addr().(*net.TCPAddr).Port

	// 2. Setup allowed TCP server
	allowedLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() {
		_ = allowedLn.Close()
	}()

	var allowedHits atomic.Int32
	go func() {
		for {
			conn, err := allowedLn.Accept()
			if err != nil {
				return
			}
			allowedHits.Add(1)
			reqBuf := make([]byte, 512)
			_, _ = conn.Read(reqBuf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"))
			time.Sleep(50 * time.Millisecond)
			_ = conn.Close()
		}
	}()

	allowedPort := allowedLn.Addr().(*net.TCPAddr).Port

	// 3. Configure network policy with blocked target
	execID := fmt.Sprintf("test-proxy-%d", time.Now().UnixNano())
	opts := &types.Options{
		ExecutionId: execID,
		ExcludeTargets: []string{
			fmt.Sprintf("127.0.0.1:%d", blockedPort),
		},
	}

	np, err := networkpolicy.New(networkpolicy.Options{
		DenyList: []string{
			fmt.Sprintf("127.0.0.1:%d", blockedPort),
		},
	})
	require.NoError(t, err)

	d := &protocolstate.Dialers{
		NetworkPolicy:  np,
		ExcludeTargets: opts.ExcludeTargets,
	}
	_ = protocolstate.Init(opts)
	// Override with our strict policy for this test
	if existing := protocolstate.GetDialersWithId(execID); existing != nil {
		existing.NetworkPolicy = np
	} else {
		// Mock dialer in case Init didn't populate for test
		_ = d
	}

	// 4. Start headless proxy
	proxy, err := newHeadlessProxy(opts)
	require.NoError(t, err)
	defer func() {
		_ = proxy.Close()
	}()

	// 5. Test CONNECT to blocked destination
	clientConn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() {
		_ = clientConn.Close()
	}()

	connectReq := fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", blockedPort, blockedPort)
	_, err = clientConn.Write([]byte(connectReq))
	require.NoError(t, err)

	reader := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Zero(t, blockedHits.Load(), "blocked host must never receive connection")

	// 6. Test GET to blocked destination
	clientConn2, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() {
		_ = clientConn2.Close()
	}()

	getReq := fmt.Sprintf("GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", blockedPort, blockedPort)
	_, err = clientConn2.Write([]byte(getReq))
	require.NoError(t, err)

	reader2 := bufio.NewReader(clientConn2)
	resp2, err := http.ReadResponse(reader2, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, resp2.StatusCode)
	require.Zero(t, blockedHits.Load(), "blocked host must never receive connection")

	// 7. Test CONNECT to allowed destination
	clientConn3, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() {
		_ = clientConn3.Close()
	}()

	allowedReq := fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", allowedPort, allowedPort)
	_, err = clientConn3.Write([]byte(allowedReq))
	require.NoError(t, err)

	reader3 := bufio.NewReader(clientConn3)
	resp3, err := http.ReadResponse(reader3, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp3.StatusCode)

	// Send data through tunnel
	_, err = clientConn3.Write([]byte("GET / HTTP/1.1\r\nHost: test\r\n\r\n"))
	require.NoError(t, err)

	buf := make([]byte, 1024)
	n, err := reader3.Read(buf)
	// Windows can return the tunneled bytes and a connection-abort error
	// once the target closes and the proxy tears the tunnel down.
	require.Contains(t, string(buf[:n]), "200 OK")
	if n == 0 {
		require.NoError(t, err)
	}
	require.Equal(t, int32(1), allowedHits.Load())
}

func TestHeadlessProxy_RealChromeWebSocketEndToEnd(t *testing.T) {
	// 1. Setup blocked WebSocket server
	blockedLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() {
		_ = blockedLn.Close()
	}()

	var blockedHits atomic.Int32
	go func() {
		for {
			conn, err := blockedLn.Accept()
			if err != nil {
				return
			}
			blockedHits.Add(1)
			_ = conn.Close()
		}
	}()

	blockedPort := blockedLn.Addr().(*net.TCPAddr).Port

	// 2. Configure network policy with blocked target
	execID := fmt.Sprintf("test-chrome-ws-%d", time.Now().UnixNano())
	opts := &types.Options{
		ExecutionId: execID,
		ExcludeTargets: []string{
			fmt.Sprintf("127.0.0.1:%d", blockedPort),
		},
		ShowBrowser: false,
	}

	np, err := networkpolicy.New(networkpolicy.Options{
		DenyList: []string{
			fmt.Sprintf("127.0.0.1:%d", blockedPort),
		},
	})
	require.NoError(t, err)

	_ = protocolstate.Init(opts)
	if existing := protocolstate.GetDialersWithId(execID); existing != nil {
		existing.NetworkPolicy = np
	}

	// 3. Start headless proxy
	proxy, err := newHeadlessProxy(opts)
	require.NoError(t, err)
	defer func() {
		_ = proxy.Close()
	}()

	// 4. Launch Chrome with proxy and <-loopback>
	chromeLauncher := launcher.New().
		Leakless(false).
		Headless(true).
		Proxy(proxy.Addr()).
		Set("proxy-bypass-list", "<-loopback>")

	if bin, hasChrome := launcher.LookPath(); hasChrome {
		chromeLauncher.Bin(bin)
	} else {
		t.Skip("Chrome binary not found on system, skipping end-to-end browser test")
	}

	controlURL, err := chromeLauncher.Launch()
	if err != nil {
		t.Skipf("Chrome launch failed in test environment: %v", err)
	}

	browser := rod.New().ControlURL(controlURL).MustConnect()
	defer func() {
		_ = browser.Close()
	}()

	page, err := browser.Page(proto.TargetCreateTarget{URL: "about:blank"})
	require.NoError(t, err)
	defer func() {
		_ = page.Close()
	}()

	script := fmt.Sprintf(`() => new Promise((resolve) => {
		try {
			const ws = new WebSocket("ws://127.0.0.1:%d/");
			ws.onopen = () => resolve("OPEN");
			ws.onerror = () => resolve("ERROR");
			setTimeout(() => resolve("TIMEOUT"), 3000);
		} catch (err) {
			resolve("ERROR");
		}
	})`, blockedPort)

	res, err := page.Eval(script)
	require.NoError(t, err)
	// ERROR and TIMEOUT both mean the socket never opened. Slow runners such as
	// Windows can exceed the 3s in-page timer, so only OPEN is a failure here.
	require.NotEqual(t, "OPEN", res.Value.String(), "blocked WebSocket must not open")
	require.Zero(t, blockedHits.Load(), "blocked WebSocket server must never receive connections from Chrome")
}

func TestHeadlessProxy_IPv4MappedIPv6WithUpstreamProxy(t *testing.T) {
	// 1. Setup mock upstream HTTP proxy
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() {
		_ = upstreamLn.Close()
	}()

	var upstreamHits atomic.Int32
	go func() {
		for {
			conn, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			_ = conn.Close()
		}
	}()

	// 2. Configure options with upstream proxy and restricted local network / excluded 127.0.0.1
	execID := fmt.Sprintf("test-mapped-proxy-%d", time.Now().UnixNano())
	opts := &types.Options{
		ExecutionId:                execID,
		AliveHttpProxy:             "http://" + upstreamLn.Addr().String(),
		ExcludeTargets:             []string{"127.0.0.1"},
		RestrictLocalNetworkAccess: true,
	}

	err = protocolstate.Init(opts)
	require.NoError(t, err)

	// 3. Start headless proxy
	proxy, err := newHeadlessProxy(opts)
	require.NoError(t, err)
	defer func() {
		_ = proxy.Close()
	}()

	// 4. Test mapped IPv6 variations
	targets := []string{
		"[::ffff:127.0.0.1]:9999",
		"[0:0:0:0:0:ffff:127.0.0.1]:9999",
		"[::ffff:169.254.169.254]:80",
	}

	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			conn, err := net.Dial("tcp", proxy.Addr())
			require.NoError(t, err)
			defer func() {
				_ = conn.Close()
			}()

			connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
			_, err = conn.Write([]byte(connectReq))
			require.NoError(t, err)

			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, nil)
			require.NoError(t, err)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
		})
	}

	// Assert upstream proxy never received any connection for blocked mapped literals
	require.Zero(t, upstreamHits.Load(), "upstream proxy must not be reached for denied mapped literals")
}

func TestHeadlessProxy_ConnectKeepsBufferedBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	got := make(chan string, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4)
		n, _ := io.ReadFull(conn, buf)
		got <- string(buf[:n])
		_, _ = conn.Write([]byte("PONG"))
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	payload := fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\nPING", port, port)
	_, err = conn.Write([]byte(payload))
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	select {
	case body := <-got:
		require.Equal(t, "PING", body, "bytes sent with CONNECT must reach the target")
	case <-time.After(3 * time.Second):
		t.Fatal("target did not receive the bytes sent with CONNECT")
	}

	reply := make([]byte, 4)
	_, err = reader.Read(reply)
	require.NoError(t, err)
	require.Equal(t, "PONG", string(reply))
}

func TestHeadlessProxy_RefusesNameResolvingToExcludedIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	var hits atomic.Int32
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			hits.Add(1)
			_ = conn.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	proxy := startHeadlessProxy(t, []string{"127.0.0.1"})

	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	req := fmt.Sprintf("CONNECT localhost:%d HTTP/1.1\r\nHost: localhost:%d\r\n\r\n", port, port)
	_, err = conn.Write([]byte(req))
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.NotEqual(t, http.StatusOK, resp.StatusCode)
	require.Zero(t, hits.Load(), "a name that resolves to an excluded address must not be dialed")
}

func startHeadlessProxy(t *testing.T, deny []string) *headlessProxy {
	t.Helper()
	execID := fmt.Sprintf("test-proxy-%d", time.Now().UnixNano())
	opts := &types.Options{
		ExecutionId:    execID,
		ExcludeTargets: deny,
	}
	np, err := networkpolicy.New(networkpolicy.Options{DenyList: deny})
	require.NoError(t, err)
	_ = protocolstate.Init(opts)
	if existing := protocolstate.GetDialersWithId(execID); existing != nil {
		existing.NetworkPolicy = np
		existing.ExcludeTargets = deny
	}
	proxy, err := newHeadlessProxy(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

func TestDialThroughUpstreamProxy_KeepsBytesBehindConnectResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		// a destination that speaks first: its banner arrives in the same
		// segment as the 200 response
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-banner\r\n"))
	}()

	conn, err := dialThroughUpstreamProxy(ln.Addr().String(), "example.com:22")
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "SSH-2.0-banner\r\n", line)
}

func TestDialThroughUpstreamProxy_HandshakeTimesOut(t *testing.T) {
	orig := upstreamProxyTimeout
	upstreamProxyTimeout = 300 * time.Millisecond
	defer func() { upstreamProxyTimeout = orig }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		<-release // accepts the connection and never answers
	}()

	done := make(chan error, 1)
	go func() {
		_, err := dialThroughUpstreamProxy(ln.Addr().String(), "example.com:443")
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("dialing through an unresponsive upstream proxy did not time out")
	}
}

func TestDialThroughUpstreamProxy_NonOKStatusIsAnError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"))
		// the dialer must drop its side of the connection
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rerr := conn.Read(make([]byte, 1))
		if rerr == io.EOF {
			close(closed)
		}
	}()

	conn, err := dialThroughUpstreamProxy(ln.Addr().String(), "example.com:443")
	require.Error(t, err)
	require.Nil(t, conn)
	require.Contains(t, err.Error(), "407")
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("connection to the upstream proxy was left open after a refused CONNECT")
	}
}

func TestDialThroughUpstreamProxy_FragmentedResponseThenStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		// header split over several writes, early data in the last one, more later
		for _, part := range []string{"HTTP/1.1 200 Conn", "ection Established\r\n", "\r\nA", "B"} {
			_, _ = conn.Write([]byte(part))
			time.Sleep(20 * time.Millisecond)
		}
		_, _ = conn.Write([]byte("CD"))
	}()

	conn, err := dialThroughUpstreamProxy(ln.Addr().String(), "example.com:443")
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.Equal(t, "ABCD", string(got))
}

func TestDialThroughUpstreamProxy_DeadlineClearedAfterHandshake(t *testing.T) {
	orig := upstreamProxyTimeout
	upstreamProxyTimeout = 200 * time.Millisecond
	defer func() { upstreamProxyTimeout = orig }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
		// an idle tunnel longer than the handshake budget must stay usable
		time.Sleep(500 * time.Millisecond)
		_, _ = conn.Write([]byte("late"))
	}()

	conn, err := dialThroughUpstreamProxy(ln.Addr().String(), "example.com:443")
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	// Do not set a read deadline here: it would replace the handshake deadline
	// this test checks. A watchdog bounds the wait instead.
	watchdog := time.AfterFunc(3*time.Second, func() { _ = conn.Close() })
	defer watchdog.Stop()
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "late", string(buf))
}

func TestHeadlessProxy_InterimResponseDoesNotShiftKeepAlive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		for i := 1; i <= 2; i++ {
			req, readErr := http.ReadRequest(br)
			if readErr != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			if i == 1 {
				_, _ = conn.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
			}
			body := fmt.Sprintf("answer-%d", i)
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)

	_, err = fmt.Fprintf(conn, "POST http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi", port, port)
	require.NoError(t, err)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusContinue, resp.StatusCode)
	resp, err = http.ReadResponse(reader, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "answer-1", string(body))

	_, err = fmt.Fprintf(conn, "GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n", port, port)
	require.NoError(t, err)
	resp, err = http.ReadResponse(reader, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "answer-2", string(body))
}

// TestHeadlessProxy_DoesNotForwardProxyCredentials checks that the credentials
// a client sends to the proxy do not reach the origin.
func TestHeadlessProxy_DoesNotForwardProxyCredentials(t *testing.T) {
	got := make(chan string, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Proxy-Authorization") + "|" + r.Header.Get("Proxy-Connection")
		_, _ = w.Write([]byte("ok"))
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = fmt.Fprintf(conn, "GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\n\r\n", port, port)
	require.NoError(t, err)
	_, err = http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, "|", <-got)
}

// TestHeadlessProxy_ClientCloseDuringPendingResponseClosesUpstream checks
// that a client going away while the origin answer is still pending (a
// cancelled navigation, a closed page) tears the upstream request down:
// the origin's request context must end, or its handler stays parked and
// the connection outlives the browser until proxy.Close.
func TestHeadlessProxy_ClientCloseDuringPendingResponseClosesUpstream(t *testing.T) {
	requestStarted := make(chan struct{}, 1)
	requestDone := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		requestStarted <- struct{}{}
		<-r.Context().Done()
		close(requestDone)
	}))
	// t.Cleanup, not defer: the proxy cleanup registered below runs first and
	// closes the upstream connection, so this close never waits on the handler.
	t.Cleanup(origin.Close)

	proxy := startHeadlessProxy(t, nil)
	clientConn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)

	host := strings.TrimPrefix(origin.URL, "http://")
	_, err = fmt.Fprintf(clientConn, "GET %s/ HTTP/1.1\r\nHost: %s\r\n\r\n", origin.URL, host)
	require.NoError(t, err)

	select {
	case <-requestStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the origin never saw the request")
	}

	// The browser goes away while the response is pending.
	require.NoError(t, clientConn.Close())

	select {
	case <-requestDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy kept the upstream request after the client left")
	}
}

// TestDialThroughUpstreamProxy_AcceptsAny2xx checks that an upstream proxy
// answering CONNECT with any 2xx status, not only 200, opens the tunnel, as
// RFC 9110 section 9.3.6 describes.
func TestDialThroughUpstreamProxy_AcceptsAny2xx(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = conn.Write([]byte("HTTP/1.1 201 Created\r\n\r\n"))
		buf := make([]byte, 4)
		if _, readErr := io.ReadFull(conn, buf); readErr != nil {
			return
		}
		_, _ = conn.Write(buf)
	}()

	conn, err := dialThroughUpstreamProxy(ln.Addr().String(), "example.com:443")
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))
}

// upgradeOrigin starts a raw server that answers the upgrade request with the
// given responses and then echoes the tunneled bytes back.
func upgradeOrigin(t *testing.T, responses ...string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		for _, resp := range responses {
			if _, writeErr := conn.Write([]byte(resp)); writeErr != nil {
				return
			}
		}
		_, _ = io.Copy(conn, conn)
	}()
	return ln
}

const switchProtocolsResponse = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"

func upgradeRequest(host string) string {
	return fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", host, host)
}

// TestHeadlessProxy_UpgradeTunnelSurvivesIdleAfterUpgrade checks that the
// client-gone watcher's poll deadline does not leak into the tunnel: an
// upgraded connection that stays idle far longer than the poll interval must
// still carry bytes.
func TestHeadlessProxy_UpgradeTunnelSurvivesIdleAfterUpgrade(t *testing.T) {
	ln := upgradeOrigin(t, switchProtocolsResponse)
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	_, err = fmt.Fprint(conn, upgradeRequest(host))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

	// Idle far longer than the watcher's poll interval, then use the tunnel.
	time.Sleep(500 * time.Millisecond)
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))
}

// TestHeadlessProxy_UpgradePassesInformationalResponses checks that
// informational responses before the 101, such as 103 Early Hints, reach the
// client and do not end the upgrade.
func TestHeadlessProxy_UpgradePassesInformationalResponses(t *testing.T) {
	ln := upgradeOrigin(t, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n", switchProtocolsResponse)
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	_, err = fmt.Fprint(conn, upgradeRequest(host))
	require.NoError(t, err)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusEarlyHints, resp.StatusCode)
	resp, err = http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))
}

// TestHeadlessProxy_UpgradeClientHalfCloseBefore101DoesNotPanic checks the
// race where the client half-closes while the 101 is in flight: the watcher
// tears the upstream down, and the upgrade branch must not tunnel through a
// cleared connection.
func TestHeadlessProxy_UpgradeClientHalfCloseBefore101DoesNotPanic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		// The 101 answers at once, so it lands in the proxy while the client's
		// half-close is in flight.
		_, _ = conn.Write([]byte(switchProtocolsResponse))
		_, _ = io.Copy(io.Discard, conn)
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	_, err = fmt.Fprint(conn, upgradeRequest(host))
	require.NoError(t, err)
	// Half-close while the proxy is between reading the 101 and tunneling: the
	// watcher's in-flight poll then clears the upstream after the response was
	// already read.
	time.Sleep(10 * time.Millisecond)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		// The watcher won before the 101 was read. That must be a clean
		// connection closure: never the test's own safety deadline, and never
		// a malformed answer from the proxy.
		var netErr net.Error
		require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the proxy neither answered nor closed the connection")
		require.True(t, isConnectionClosure(err), "expected a connection closure, got %v", err)
		return
	}
	// The 101 was read before the clear: the proxy must close instead of
	// tunneling through the cleared upstream. A timeout here means the proxy
	// never closed.
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	_, copyErr := io.Copy(io.Discard, reader)
	if copyErr != nil {
		// io.Copy reports a clean close as nil; anything else must be an
		// expected connection closure, never the test's own safety deadline.
		var netErr net.Error
		require.False(t, errors.As(copyErr, &netErr) && netErr.Timeout(), "the proxy never closed the connection")
		require.True(t, isConnectionClosure(copyErr), "expected a connection closure, got %v", copyErr)
	}
}

// TestHeadlessProxy_ReplaysIdempotentRequestOnStaleReusedConnection checks
// that a GET on a reused connection the origin already closed is sent again
// on a fresh connection instead of answering the client with 502.
func TestHeadlessProxy_ReplaysIdempotentRequestOnStaleReusedConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		for i := 1; i <= 2; i++ {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			req, readErr := http.ReadRequest(bufio.NewReader(conn))
			if readErr != nil {
				_ = conn.Close()
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			body := fmt.Sprintf("answer-%d", i)
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			// Close right after the answer: the proxy's reused connection is now
			// stale, as after an origin idle timeout.
			_ = conn.Close()
		}
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	// The origin closed its side; the next request reuses the stale connection
	// and must be replayed on a fresh one.
	time.Sleep(50 * time.Millisecond)
	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err = http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "answer-2", string(body))
}

// TestHeadlessProxy_DoesNotReplayPostWithBody checks that a non-idempotent
// request is never sent twice: on a stale reused connection the client gets
// a 502 and the origin never sees a second connection.
func TestHeadlessProxy_DoesNotReplayPostWithBody(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	secondConn := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			_ = conn.Close()
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		_ = conn.Close()
		conn, acceptErr = ln.Accept()
		if acceptErr != nil {
			return
		}
		secondConn <- struct{}{}
		_ = conn.Close()
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	time.Sleep(50 * time.Millisecond)
	_, err = fmt.Fprintf(conn, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\ndata", host, host)
	require.NoError(t, err)
	resp, err = http.ReadResponse(reader, nil)
	if err != nil {
		// A closed connection is acceptable; the proxy going silent is not.
		var netErr net.Error
		require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the proxy neither answered nor closed the connection")
		require.True(t, isConnectionClosure(err), "expected a connection closure, got %v", err)
	} else {
		// Either a 502 or a closed connection is acceptable: the POST must
		// simply never be replayed.
		require.Equal(t, http.StatusBadGateway, resp.StatusCode)
	}

	select {
	case <-secondConn:
		t.Fatal("the POST was replayed on a fresh connection")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestHeadlessProxy_ClientCloseDuringStalledBodyClosesUpstream checks that a
// client leaving while the origin has sent only the headers (the body never
// arrives) still tears the upstream request down.
func TestHeadlessProxy_ClientCloseDuringStalledBodyClosesUpstream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	upstreamClosed := make(chan struct{})
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		// Headers promise a body that never comes.
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"))
		buf := make([]byte, 1)
		_, _ = conn.Read(buf) // ends when the proxy closes the connection
		close(upstreamClosed)
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	clientConn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)

	_, err = fmt.Fprintf(clientConn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// The browser goes away while the body is stalled.
	require.NoError(t, clientConn.Close())

	select {
	case <-upstreamClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy kept the stalled upstream request after the client left")
	}
}

func TestPlainHTTPAddress(t *testing.T) {
	for host, want := range map[string]string{
		"example.com":       "example.com:80",
		"example.com:8080":  "example.com:8080",
		"127.0.0.1":         "127.0.0.1:80",
		"[::1]":             "[::1]:80",
		"[::1]:8080":        "[::1]:8080",
		"[2001:db8::1]":     "[2001:db8::1]:80",
		"[2001:db8::1]:443": "[2001:db8::1]:443",
	} {
		require.Equal(t, want, plainHTTPAddress(host), host)
	}
}

// TestHeadlessProxy_DoesNotReplayAfterClientDisconnect checks that a client
// leaving while the answer to its replayable request is still pending does
// not send the request again: the watcher's teardown must not turn into a
// replay on a fresh connection.
func TestHeadlessProxy_DoesNotReplayAfterClientDisconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	secondConn := make(chan struct{}, 1)
	secondRequest := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		req, readErr := http.ReadRequest(br)
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		// Read the second request but never answer it: the proxy is left
		// waiting on a response when the client goes away.
		req, readErr = http.ReadRequest(br)
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		secondRequest <- struct{}{}
		conn2, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		secondConn <- struct{}{}
		_ = conn2.Close()
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	// The second request stays unanswered; the client goes away while the
	// proxy waits for it. Wait for the origin to hold the request first, or
	// the test could pass without exercising the replay suppression.
	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	select {
	case <-secondRequest:
	case <-time.After(5 * time.Second):
		t.Fatal("the origin never received the second request")
	}
	require.NoError(t, conn.Close())

	select {
	case <-secondConn:
		t.Fatal("the cancelled request was replayed on a fresh connection")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestHeadlessProxy_SpendsOneReplayAcrossWriteAndReadFailures checks that a
// replayable request is sent again at most once: when the write to a stale
// connection fails and the replacement connection dies before answering, the
// client gets a 502 instead of the request reaching a third connection.
func TestHeadlessProxy_SpendsOneReplayAcrossWriteAndReadFailures(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	thirdConn := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			_ = conn.Close()
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		// Let the proxy read the answer, then reset the connection so the
		// next write to it fails instead of only the read.
		time.Sleep(150 * time.Millisecond)
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetLinger(0)
		}
		_ = conn.Close()

		// The one allowed replay lands on a second connection, which dies
		// before answering.
		conn, acceptErr = ln.Accept()
		if acceptErr != nil {
			return
		}
		req, readErr = http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			_ = conn.Close()
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_ = conn.Close()

		// Any further dial means the replay budget was spent twice.
		conn, acceptErr = ln.Accept()
		if acceptErr != nil {
			return
		}
		thirdConn <- struct{}{}
		_ = conn.Close()
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Wait for the reset to reach the proxy's kernel, then reuse the stale
	// connection.
	time.Sleep(300 * time.Millisecond)
	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err = http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode)

	select {
	case <-thirdConn:
		t.Fatal("the request was replayed on a third connection")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestHeadlessProxy_UpgradeRefusedStalledBodyWatchesClient checks that a
// refused upgrade is relayed like any other response: when its body stalls
// and the client goes away, the watcher must still tear the upstream down.
func TestHeadlessProxy_UpgradeRefusedStalledBodyWatchesClient(t *testing.T) {
	upstreamClosed := make(chan struct{}, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		// Refuse the upgrade with a large body that never arrives.
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, readErr = conn.Read(make([]byte, 1)); readErr != nil {
			var netErr net.Error
			if !errors.As(readErr, &netErr) || !netErr.Timeout() {
				upstreamClosed <- struct{}{}
			}
		}
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	_, err = fmt.Fprint(conn, upgradeRequest(host))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// The body stalls; the client goes away. The proxy must close the
	// upstream instead of waiting on the body forever.
	require.NoError(t, conn.Close())

	select {
	case <-upstreamClosed:
	case <-time.After(6 * time.Second):
		t.Fatal("the proxy kept the stalled refusal after the client left")
	}
}

// TestHeadlessProxy_PipelinedRequestDoesNotDisarmWatcher checks that a
// pipelined request buffered behind the current one does not end the
// client-gone watch: a client leaving while the first response stalls must
// still tear the upstream down.
func TestHeadlessProxy_PipelinedRequestDoesNotDisarmWatcher(t *testing.T) {
	upstreamClosed := make(chan struct{}, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, readErr = conn.Read(make([]byte, 1)); readErr != nil {
			var netErr net.Error
			if !errors.As(readErr, &netErr) || !netErr.Timeout() {
				upstreamClosed <- struct{}{}
			}
		}
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// The second request is pipelined behind the first.
	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\nGET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host, host, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// The body stalls; the client goes away with a request still pipelined.
	require.NoError(t, conn.Close())

	select {
	case <-upstreamClosed:
	case <-time.After(6 * time.Second):
		t.Fatal("the pipelined request disarmed the client-gone watcher")
	}
}

// TestHeadlessProxy_DoesNotReplayAfterPartialResponse checks that only a
// connection closed before any response byte (io.EOF) is replayed: when the
// origin answers with a truncated response, the request was processed and
// must not be sent again.
func TestHeadlessProxy_DoesNotReplayAfterPartialResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	replayedConn := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		req, readErr := http.ReadRequest(br)
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		// The second request on the kept-alive connection gets a truncated
		// response: it was processed, so it must not be replayed.
		req, readErr = http.ReadRequest(br)
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-"))
		_ = conn.Close()

		conn2, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		replayedConn <- struct{}{}
		_ = conn2.Close()
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err = http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadGateway, resp.StatusCode)

	select {
	case <-replayedConn:
		t.Fatal("the request was replayed after a partial response arrived")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestHeadlessProxy_FullPipelineBufferDoesNotDisarmWatcher checks the edge
// where pipelined bytes fill the client reader: Peek then keeps reporting
// bufio.ErrBufferFull without touching the socket, which must not hide a
// client disconnect while the response stalls.
func TestHeadlessProxy_FullPipelineBufferDoesNotDisarmWatcher(t *testing.T) {
	upstreamClosed := make(chan struct{}, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, readErr = conn.Read(make([]byte, 1)); readErr != nil {
			var netErr net.Error
			if !errors.As(readErr, &netErr) || !netErr.Timeout() {
				upstreamClosed <- struct{}{}
			}
		}
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Pipeline a second request padded far beyond the client reader's buffer.
	pad := strings.Repeat("a", 8192)
	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\nGET http://%s/ HTTP/1.1\r\nHost: %s\r\nX-Pad: %s\r\n\r\n", host, host, host, host, pad)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// The body stalls with the reader full of pipelined bytes; the client
	// goes away and the proxy must still tear the upstream down.
	require.NoError(t, conn.Close())

	select {
	case <-upstreamClosed:
	case <-time.After(6 * time.Second):
		t.Fatal("a full pipeline buffer disarmed the client-gone watcher")
	}
}

// TestHeadlessProxy_DrainedPipelineBytesReachTheNextRequest checks that the
// pipelined bytes the watcher holds aside while a response is pending reach
// the next request intact. The padded second request is sent only after the
// origin holds the first, so it can only arrive through the watcher, and the
// origin holds its answer until the watcher reports a nonempty held batch
// through clientBytesHeldHook. The origin rejects a second request whose pad
// differs.
func TestHeadlessProxy_DrainedPipelineBytesReachTheNextRequest(t *testing.T) {
	pad := strings.Repeat("a", 8192)
	firstSeen := make(chan struct{})
	heldBytes := make(chan int, 1)
	hook := func(held int) {
		select {
		case heldBytes <- held:
		default:
		}
	}
	clientBytesHeldHook.Store(&hook)
	t.Cleanup(func() { clientBytesHeldHook.Store(nil) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		for i := 1; i <= 2; i++ {
			req, readErr := http.ReadRequest(br)
			if readErr != nil {
				return
			}
			if i == 1 {
				close(firstSeen)
				// Hold the answer until the watcher kept a nonempty batch of
				// the pipelined bytes; no drain, no answer, a failed test.
				select {
				case held := <-heldBytes:
					if held == 0 {
						return
					}
				case <-time.After(5 * time.Second):
					return
				}
			}
			if i == 2 && req.Header.Get("X-Pad") != pad {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			body := fmt.Sprintf("answer-%d", i)
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		}
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	<-firstSeen
	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nX-Pad: %s\r\n\r\n", host, host, pad)
	require.NoError(t, err)
	for i := 1; i <= 2; i++ {
		resp, readErr := http.ReadResponse(reader, nil)
		require.NoError(t, readErr)
		body, readErr := io.ReadAll(resp.Body)
		require.NoError(t, readErr)
		require.Equal(t, fmt.Sprintf("answer-%d", i), string(body))
	}
}

// TestHeadlessProxy_PipelineBoundKeepsLiveClientResponse checks the policy
// for a client that pipelines more than the held-byte bound behind a pending
// response: the proxy stops reading it, and the response still arrives whole.
func TestHeadlessProxy_PipelineBoundKeepsLiveClientResponse(t *testing.T) {
	firstSeen := make(chan struct{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		close(firstSeen)
		time.Sleep(1500 * time.Millisecond)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	host := ln.Addr().String()

	proxy := startHeadlessProxy(t, nil)
	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host, host)
	require.NoError(t, err)
	<-firstSeen
	go func() {
		// Back-pressure may block this write; the response must not wait on it.
		junk := strings.Repeat("x", maxHeldClientBytes+(64<<10))
		_, _ = conn.Write([]byte(junk))
	}()
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	// The proxy ends the connection with unread client bytes behind it: the
	// client must see a clean close after the response, not a reset (a reset
	// can discard the response, as Windows does).
	_, err = reader.ReadByte()
	require.ErrorIs(t, err, io.EOF)
}

// gatedConnectProxy starts an upstream proxy that tunnels every CONNECT to
// origin. The second CONNECT is held: connectSeen fires when it arrives and
// its 200 is sent only after release is closed.
func gatedConnectProxy(t *testing.T, origin string, resetOnEnd bool) (proxyAddr string, connectSeen, release, replacementClosed chan struct{}, fixtureFailed *atomic.Bool) {
	t.Helper()
	connectSeen = make(chan struct{})
	release = make(chan struct{})
	replacementClosed = make(chan struct{})
	fixtureFailed = &atomic.Bool{}
	var connects atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				req, readErr := http.ReadRequest(bufio.NewReader(conn))
				if readErr != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				if connects.Add(1) == 2 {
					// The replacement connection: report when the proxy
					// closes it, whatever way it ends.
					defer close(replacementClosed)
					close(connectSeen)
					<-release
				}
				if _, writeErr := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); writeErr != nil {
					return
				}
				dest, dialErr := net.DialTimeout("tcp", origin, 2*time.Second)
				if dialErr != nil {
					fixtureFailed.Store(true)
					return
				}
				defer func() { _ = dest.Close() }()
				go func() {
					// The proxy ending its side ends the tunnel.
					_, _ = io.Copy(dest, conn)
					_ = dest.Close()
				}()
				_, _ = io.Copy(conn, dest)
				if tcpConn, ok := conn.(*net.TCPConn); ok && resetOnEnd {
					// Reset toward the proxy, so its next write on the
					// reused tunnel fails instead of only its read.
					_ = tcpConn.SetLinger(0)
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), connectSeen, release, replacementClosed, fixtureFailed
}

// replacementDialFixture runs one scenario for the replacement-dial tests.
// The origin answers the first request, then makes the reused connection
// stale: with staleByReset it resets the connection (the next write fails),
// otherwise it reads the second request and closes without a response byte
// (the next read fails). Any request that reaches a later origin connection
// is a replay and is reported on replayed. leaveAfterConnect is called with
// the client connection once the replacement CONNECT is held.
func replacementDialFixture(t *testing.T, staleByReset bool, pipelineBytes, lateBytes string) {
	t.Helper()
	replayed := make(chan struct{}, 1)
	var conns atomic.Int32
	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = originLn.Close() }()
	go func() {
		for {
			conn, acceptErr := originLn.Accept()
			if acceptErr != nil {
				return
			}
			n := conns.Add(1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				req, readErr := http.ReadRequest(br)
				if readErr != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				if n > 1 {
					replayed <- struct{}{}
					return
				}
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				if staleByReset {
					// The tunnel to the proxy is reset when this side ends.
					time.Sleep(150 * time.Millisecond)
					return
				}
				// Read the second request, close without answering.
				_, _ = http.ReadRequest(br)
			}(conn)
		}
	}()

	upstreamAddr, connectSeen, release, replacementClosed, fixtureFailed := gatedConnectProxy(t, originLn.Addr().String(), staleByReset)
	execID := fmt.Sprintf("test-proxy-replay-dial-%d", time.Now().UnixNano())
	opts := &types.Options{ExecutionId: execID, AliveHttpProxy: "http://" + upstreamAddr}
	require.NoError(t, protocolstate.Init(opts))
	proxy, err := newHeadlessProxy(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })

	conn, err := net.Dial("tcp", proxy.Addr())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	host := originLn.Addr().String()

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	_, err = io.ReadAll(resp.Body)
	require.NoError(t, err)

	if staleByReset {
		time.Sleep(300 * time.Millisecond)
	} else {
		time.Sleep(50 * time.Millisecond)
	}
	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n%s", host, host, pipelineBytes)
	require.NoError(t, err)

	// The replacement dial is now waiting on the held CONNECT: leave then.
	select {
	case <-connectSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy never started the replacement dial")
	}
	if lateBytes != "" {
		// Pipelined bytes arrive during the held dial, then the client leaves:
		// the close sits right behind them in the socket.
		_, err = conn.Write([]byte(lateBytes))
		require.NoError(t, err)
	}
	require.NoError(t, conn.Close())
	time.Sleep(100 * time.Millisecond)
	close(release)

	// The proxy must close the replacement connection without a request on
	// it. A stalled replacement or a failed fixture dial fails the test.
	select {
	case <-replacementClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy never closed the replacement connection")
	}
	require.False(t, fixtureFailed.Load(), "the fixture could not dial the origin")
	select {
	case <-replayed:
		t.Fatal("the cancelled request was replayed on the replacement connection")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestHeadlessProxy_DoesNotReplayWhenClientLeavesDuringReplacementDialAfterRead(t *testing.T) {
	replacementDialFixture(t, false, "", "")
}

func TestHeadlessProxy_DoesNotReplayWhenClientLeavesDuringReplacementDialAfterWrite(t *testing.T) {
	replacementDialFixture(t, true, "", "")
}

// TestHeadlessProxy_DoesNotReplayWithPipelinedBytesBuffered covers the guard
// reaching past buffered bytes: part of the next request is already held
// when the client leaves, which must not count as proof it stayed.
func TestHeadlessProxy_DoesNotReplayWithPipelinedBytesBuffered(t *testing.T) {
	replacementDialFixture(t, false, "GET http://x/ HT", "")
}

// isConnectionClosure reports whether err is the peer closing the connection:
// EOF, a response cut off before its first byte (http.ReadResponse reports a
// clean close that way) or a reset. A timeout or a malformed answer is not.
func isConnectionClosure(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)
}

// TestHeadlessProxy_DoesNotReplayWhenBytesArriveDuringReplacementDial covers
// pipelined bytes that reach the socket during the held dial with the
// disconnect right behind them, on both replay paths. Seeing bytes must not
// count as the client being present.
func TestHeadlessProxy_DoesNotReplayWhenBytesArriveDuringReplacementDialAfterRead(t *testing.T) {
	replacementDialFixture(t, false, "", "GET http://x/ HT")
}

func TestHeadlessProxy_DoesNotReplayWhenBytesArriveDuringReplacementDialAfterWrite(t *testing.T) {
	replacementDialFixture(t, true, "", "GET http://x/ HT")
}

// TestHeadlessProxy_BlockedHostStaysBlockedOnKeptAliveConnection checks that a
// request for an excluded host is refused even when it follows allowed
// requests on a connection the proxy already holds an upstream for.
func TestHeadlessProxy_BlockedHostStaysBlockedOnKeptAliveConnection(t *testing.T) {
	var allowedHits, blockedHits atomic.Int32
	newOrigin := func(hits *atomic.Int32) int {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte("ok"))
		}))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().(*net.TCPAddr).Port
	}
	allowedPort := newOrigin(&allowedHits)
	blockedPort := newOrigin(&blockedHits)

	proxy := startHeadlessProxy(t, []string{fmt.Sprintf("127.0.0.1:%d", blockedPort)})

	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			conn, err := net.Dial("tcp", proxy.Addr())
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			reader := bufio.NewReader(conn)

			// Two allowed requests: the second one reuses the upstream.
			for i := 0; i < 2; i++ {
				_, err = fmt.Fprintf(conn, "GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", allowedPort, allowedPort)
				require.NoError(t, err)
				resp, err := http.ReadResponse(reader, nil)
				require.NoError(t, err)
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)
				require.Equal(t, "ok", string(body))
			}
			require.Equal(t, int32(2), allowedHits.Swap(0))

			// The blocked host on the same connection.
			if method == http.MethodConnect {
				_, err = fmt.Fprintf(conn, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", blockedPort, blockedPort)
			} else {
				_, err = fmt.Fprintf(conn, "GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", blockedPort, blockedPort)
			}
			require.NoError(t, err)
			resp, err := http.ReadResponse(reader, nil)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, resp.Body)
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			require.Zero(t, blockedHits.Load(), "blocked host must never receive a request")
			require.Zero(t, allowedHits.Load(), "blocked request must not reach the earlier upstream")
		})
	}
}
