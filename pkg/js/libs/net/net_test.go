package net

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	jsbytes "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/bytes"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestGetTimeoutFromContext(t *testing.T) {
	t.Run("default when missing", func(t *testing.T) {
		require.Equal(t, defaultTimeout, getTimeoutFromContext(context.Background()))
	})

	t.Run("reads TcpReadTimeout", func(t *testing.T) {
		expected := 15 * time.Second
		tv := &types.Timeouts{TcpReadTimeout: expected}
		ctx := context.WithValue(context.Background(), "timeoutVariants", tv) // nolint: staticcheck
		require.Equal(t, expected, getTimeoutFromContext(ctx))
	})
}

func TestBufferedConn(t *testing.T) {
	t.Run("read drains buffered bytes first", func(t *testing.T) {
		underlying := &bytes.Buffer{}
		underlying.WriteString("hello world")

		br := bufio.NewReader(underlying)
		_, _ = br.Peek(5)

		conn := &bufferedConn{
			Conn:   &fakeConn{},
			reader: br,
		}

		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "hello world", string(buf[:n]))
	})

	t.Run("read returns EOF after buffer is drained", func(t *testing.T) {
		underlying := bytes.NewBufferString("data")
		br := bufio.NewReader(underlying)
		conn := &bufferedConn{Conn: &fakeConn{}, reader: br}

		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "data", string(buf[:n]))

		_, err = conn.Read(buf)
		require.ErrorIs(t, err, io.EOF)
	})
}

// directDial is a plain net.Dialer for tests (no fastdialer dependency).
var directDial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext

func TestDialHTTPProxy(t *testing.T) {
	t.Run("successful CONNECT tunnel", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()

		targetPayload := "hello from target"
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()

			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			_ = req.Body.Close()

			_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			_, _ = conn.Write([]byte(targetPayload))
		}()

		ctx := context.Background()
		proxyURL := fmt.Sprintf("http://%s", ln.Addr().String())
		conn, err := dialHTTPProxy(ctx, directDial, proxyURL, "example.com:443", 5*time.Second)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		require.NoError(t, err)
		require.Equal(t, targetPayload, string(buf[:n]))
	})

	t.Run("proxy returns non-200 status", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()

		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()

			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			_ = req.Body.Close()
			_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		}()

		ctx := context.Background()
		proxyURL := fmt.Sprintf("http://%s", ln.Addr().String())
		_, err = dialHTTPProxy(ctx, directDial, proxyURL, "example.com:443", 5*time.Second)
		require.Error(t, err)
		require.Contains(t, err.Error(), "403")
	})

	t.Run("invalid proxy URL", func(t *testing.T) {
		ctx := context.Background()
		_, err := dialHTTPProxy(ctx, directDial, "://bad-url", "example.com:443", 5*time.Second)
		require.Error(t, err)
	})

	t.Run("successful HTTPS CONNECT tunnel", func(t *testing.T) {
		targetPayload := "hello from secure proxy"
		proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
				return
			}
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijacking not supported", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hijacker.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()

			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_, _ = rw.WriteString(targetPayload)
			_ = rw.Flush()
		}))
		defer proxy.Close()

		ctx := context.Background()
		conn, err := dialHTTPProxy(ctx, directDial, proxy.URL, "example.com:443", 5*time.Second)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		require.NoError(t, err)
		require.Equal(t, targetPayload, string(buf[:n]))
	})

	t.Run("unreachable proxy", func(t *testing.T) {
		ctx := context.Background()
		_, err := dialHTTPProxy(ctx, directDial, "http://127.0.0.1:1", "example.com:443", 1*time.Second)
		require.Error(t, err)
	})

	t.Run("proxy auth header", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()

		gotAuth := make(chan string, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			_ = req.Body.Close()
			gotAuth <- req.Header.Get("Proxy-Authorization")
			_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		}()

		proxyURL := fmt.Sprintf("http://user:secret@%s", ln.Addr().String())
		conn, err := dialHTTPProxy(context.Background(), directDial, proxyURL, "example.com:443", 5*time.Second)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		require.Equal(t, "Basic "+basicAuth(url.UserPassword("user", "secret")), <-gotAuth)
	})
}

func TestDial(t *testing.T) {
	t.Run("missing execution id", func(t *testing.T) {
		_, err := Dial(context.Background(), "tcp", "127.0.0.1:1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "executionId")
	})

	t.Run("unsupported proxy scheme fails hard", func(t *testing.T) {
		opts := &types.Options{ExecutionId: "net-dial-scheme-" + t.Name()}
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

		ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId) // nolint: staticcheck
		ctx = context.WithValue(ctx, "proxyURL", "socks5://127.0.0.1:1080")             // nolint: staticcheck
		_, err := Dial(ctx, "tcp", "example.com:80")
		require.Error(t, err)
		require.Contains(t, err.Error(), "unsupported proxy scheme")
	})

	t.Run("invalid proxy url fails hard", func(t *testing.T) {
		opts := &types.Options{ExecutionId: "net-dial-invalid-" + t.Name()}
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

		ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId) // nolint: staticcheck
		ctx = context.WithValue(ctx, "proxyURL", "://bad")                              // nolint: staticcheck
		_, err := Dial(ctx, "tcp", "example.com:80")
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid proxy URL")
	})

	t.Run("udp with http proxy fails hard", func(t *testing.T) {
		opts := &types.Options{ExecutionId: "net-dial-udp-" + t.Name()}
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

		ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId) // nolint: staticcheck
		ctx = context.WithValue(ctx, "proxyURL", "http://127.0.0.1:8080")               // nolint: staticcheck
		_, err := Dial(ctx, "udp", "example.com:53")
		require.Error(t, err)
		require.Contains(t, err.Error(), "does not support protocol")
	})

	t.Run("proxy path enforces network policy on the target", func(t *testing.T) {
		// A proxy dial must not let a template reach a deny-listed target by
		// tunnelling it inside an HTTP CONNECT. The policy check has to run on
		// the target before the proxy is contacted.
		proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = proxyLn.Close() }()

		proxyHit := make(chan struct{}, 1)
		go func() {
			conn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			proxyHit <- struct{}{}
		}()

		opts := &types.Options{
			ExecutionId:    "net-dial-policy-" + t.Name(),
			ExcludeTargets: []string{"127.0.0.2"},
		}
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

		ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId) // nolint: staticcheck
		ctx = context.WithValue(ctx, "proxyURL", "http://"+proxyLn.Addr().String())     // nolint: staticcheck

		_, err = Dial(ctx, "tcp", "127.0.0.2:9999")
		require.Error(t, err)
		require.Contains(t, err.Error(), "not allowed by network policy")

		select {
		case <-proxyHit:
			t.Fatal("proxy was contacted for a deny-listed target")
		default:
		}
	})

	t.Run("proxy path enforces network policy on an ipv6 target", func(t *testing.T) {
		proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = proxyLn.Close() }()

		proxyHit := make(chan struct{}, 1)
		go func() {
			conn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			proxyHit <- struct{}{}
		}()

		opts := &types.Options{
			ExecutionId:    "net-dial-policy-v6-" + t.Name(),
			ExcludeTargets: []string{"::1"},
		}
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

		ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId) // nolint: staticcheck
		ctx = context.WithValue(ctx, "proxyURL", "http://"+proxyLn.Addr().String())     // nolint: staticcheck

		_, err = Dial(ctx, "tcp", "[::1]:9999")
		require.Error(t, err)
		require.Contains(t, err.Error(), "not allowed by network policy")

		select {
		case <-proxyHit:
			t.Fatal("proxy was contacted for a deny-listed ipv6 target")
		default:
		}
	})

	t.Run("open through local http proxy", func(t *testing.T) {
		target, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = target.Close() }()

		go func() {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = conn.Write([]byte("pong"))
		}()

		proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = proxyLn.Close() }()

		go func() {
			conn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()

			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			_ = req.Body.Close()
			require.Equal(t, http.MethodConnect, req.Method)
			require.Equal(t, target.Addr().String(), req.Host)

			upstream, err := net.Dial("tcp", target.Addr().String())
			if err != nil {
				return
			}
			defer func() { _ = upstream.Close() }()

			_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() { _, _ = io.Copy(upstream, conn) }()
			_, _ = io.Copy(conn, upstream)
		}()

		opts := &types.Options{ExecutionId: "net-dial-proxy-" + t.Name()}
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

		ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId)                   // nolint: staticcheck
		ctx = context.WithValue(ctx, "proxyURL", "http://"+proxyLn.Addr().String())                       // nolint: staticcheck
		ctx = context.WithValue(ctx, "timeoutVariants", &types.Timeouts{TcpReadTimeout: 5 * time.Second}) // nolint: staticcheck

		nconn, err := Open(ctx, "tcp", target.Addr().String())
		require.NoError(t, err)
		defer func() { _ = nconn.Close() }()

		buf := make([]byte, 16)
		n, err := nconn.conn.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "pong", string(buf[:n]))
	})
}

func TestRedactProxyURL(t *testing.T) {
	require.Equal(t, "http://proxy.example.com:8080", redactProxyURL("http://user:pass@proxy.example.com:8080"))
	require.Equal(t, "http://proxy.example.com:8080", redactProxyURL("http://proxy.example.com:8080"))
	require.Equal(t, "<invalid proxy URL>", redactProxyURL("://bad-url"))
}

// fakeConn is a minimal net.Conn for testing bufferedConn.
type fakeConn struct{ net.Conn }

func (f *fakeConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (f *fakeConn) Write([]byte) (int, error)        { return 0, nil }
func (f *fakeConn) Close() error                     { return nil }
func (f *fakeConn) LocalAddr() net.Addr              { return nil }
func (f *fakeConn) RemoteAddr() net.Addr             { return nil }
func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }

func TestNetConnWithoutConnection(t *testing.T) {
	t.Parallel()

	tests := map[string]func(t *testing.T) *NetConn{
		"never opened": func(*testing.T) *NetConn { return new(NetConn) },
		"already closed": func(t *testing.T) *NetConn {
			t.Helper()

			local, remote := net.Pipe()

			t.Cleanup(func() { _ = remote.Close() })

			conn := new(NetConn)
			conn.conn = local
			require.NoError(t, conn.Close())

			return conn
		},
	}
	for name, newConn := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conn := newConn(t)
			rt := goja.New()
			ctx := context.WithValue(context.Background(), jsutils.RuntimeContextKey, rt) //nolint:staticcheck
			require.NoError(t, conn.Close())
			require.ErrorContains(t, conn.Send(rt.ToValue("x")), "no connection")
			require.ErrorContains(t, conn.SendHex("78"), "no connection")
			require.ErrorContains(t, conn.SendArray(rt.ToValue([]any{120})), "no connection")

			_, err := conn.Recv(ctx, 1)
			require.ErrorContains(t, err, "no connection")

			_, err = conn.RecvFull(ctx, 1)
			require.ErrorContains(t, err, "no connection")
		})
	}
}

// wireGreeting is sent by the test server on connect. It contains bytes that
// are not valid UTF-8 (0xff, 0x80, 0xc3 0x28) to catch lossy conversions.
var wireGreeting = []byte{0xff, 0x00, 0x80, 'A', 'B', 0xc3, 0x28}

// wireServer accepts connections, sends wireGreeting and reports everything
// the client wrote before closing the connection.
func wireServer(t *testing.T) (string, <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	received := make(chan []byte, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = c.Write(wireGreeting)
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				data, _ := io.ReadAll(c)
				received <- data
			}(c)
		}
	}()
	return ln.Addr().String(), received
}

// newWireRuntime binds nuclei/net and the bytes Buffer the way scripts see
// them, with the context values the javascript compiler session provides.
func newWireRuntime(t *testing.T, addr string) *goja.Runtime {
	t.Helper()
	return newWireRuntimeWith(t, addr, &types.Options{})
}

func newWireRuntimeWith(t *testing.T, addr string, opts *types.Options) *goja.Runtime {
	t.Helper()
	if opts.ExecutionId == "" {
		opts.ExecutionId = "net-wire-" + t.Name()
	}
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

	rt := goja.New()
	rt.SetContextValue("executionId", opts.ExecutionId)
	rt.SetContextValue("timeoutVariants", &types.Timeouts{TcpReadTimeout: 2 * time.Second})
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("net", map[string]any{"Open": Open, "OpenTLS": OpenTLS, "ListenUDP": ListenUDP, "Race": Race, "Listen": Listen}))
	require.NoError(t, rt.Set("bytes", map[string]any{"Buffer": jsbytes.NewBuffer}))
	require.NoError(t, rt.Set("ADDR", addr))
	_, err := rt.RunString(`
		const hex = (u) => Array.from(u).map(b => b.toString(16).padStart(2, '0')).join('');
		const attempt = (fn) => { try { fn(); return 'no error'; } catch (e) { return String(e); } };
	`)
	require.NoError(t, err)
	return rt
}

// skipUnlessLocalhostResolves skips tests that dial a hostname target when the
// dialer does not resolve localhost to 127.0.0.1, where the test servers
// listen. Windows answers localhost in its DNS client rather than the hosts
// file, so the dialer has no address for it there.
func skipUnlessLocalhostResolves(t *testing.T) {
	t.Helper()
	dialers := protocolstate.GetDialersWithId("net-wire-" + t.Name())
	require.NotNil(t, dialers)
	dns, err := dialers.Fastdialer.GetDNSData("localhost")
	if err != nil || !slices.Contains(dns.A, "127.0.0.1") {
		t.Skipf("the dialer does not resolve localhost to 127.0.0.1 (err: %v)", err)
	}
}

func runWire(t *testing.T, rt *goja.Runtime, received <-chan []byte, code string) (string, string) {
	t.Helper()
	v, err := rt.RunString(`(function(){ const conn = net.Open('tcp', ADDR); try { ` + code + ` } finally { conn.Close(); } })()`)
	require.NoError(t, err, code)
	select {
	case data := <-received:
		return v.String(), hex.EncodeToString(data)
	case <-time.After(5 * time.Second):
		t.Fatalf("server did not report data for %s", code)
		return "", ""
	}
}

func TestNetConnSendWire(t *testing.T) {
	addr, received := wireServer(t)
	rt := newWireRuntime(t, addr)

	cases := map[string]string{
		// strings keep their previous UTF-8 behaviour
		`conn.Send('hi');`: "6869",
		`conn.Send('é');`:  "c3a9",
		// bytes are sent raw (previously Send(buffer.Bytes()) sent "65,255,1")
		`conn.Send(new Uint8Array([0x41, 0xff, 0x01]));`:     "41ff01",
		`conn.Send([0x41, 0xff, 0x01]);`:                     "41ff01",
		`conn.Send(new bytes.Buffer([0xff, 0x00]));`:         "ff00",
		`conn.Send(new bytes.Buffer([0xff, 0x00]).Bytes());`: "ff00",
		`conn.Send(new Uint8Array([1, 2, 3]).buffer);`:       "010203",
		// SendArray: numbers are bytes (previously "652551"), strings are text
		`conn.SendArray([0x41, 0xff, 1]);`:                                   "41ff01",
		`conn.SendArray(['hello', 'world']);`:                                "68656c6c6f776f726c64",
		`conn.SendArray([0x16, 'ab', new Uint8Array([1]), [2, 3]]);`:         "16616201" + "0203",
		`conn.SendArray(new Uint8Array([9]));`:                               "09",
		`conn.SendArray(new DataView(new Uint8Array([0x41, 0xff]).buffer));`: "41ff",
		// SendHex ignores whitespace and accepts a Buffer holding hex text
		`conn.SendHex('de ad\nbe ef');`:                         "deadbeef",
		`conn.SendHex(new bytes.Buffer().WriteString('cafe'));`: "cafe",
	}
	// read the greeting first: closing a socket with unread data resets the
	// connection, and Windows then drops what the server has not read yet
	for code, want := range cases {
		_, wire := runWire(t, rt, received, `conn.RecvFull(7); `+code)
		require.Equal(t, want, wire, code)
	}

	errors := map[string]string{
		`return attempt(() => conn.Send([256]));`:                                                     "index 0: value 256 is out of byte range",
		`return attempt(() => conn.Send(42));`:                                                        "expected bytes",
		`return attempt(() => conn.SendArray([1, 300]));`:                                             "index 1: value 300 is out of byte range",
		`return attempt(() => conn.SendArray([{}]));`:                                                 "index 0",
		`return (function(){ const a = []; a.push(a); return attempt(() => conn.SendArray(a)); })();`: "cyclic array",
		`return attempt(() => conn.SendHex('zz'));`:                                                   "invalid byte",
	}
	for code, msg := range errors {
		got, wire := runWire(t, rt, received, `conn.RecvFull(7); `+code)
		require.Contains(t, got, msg, code)
		require.Empty(t, wire, "nothing must be sent when the data is invalid: %s", code)
	}
}

func TestNetConnRecvWire(t *testing.T) {
	addr, received := wireServer(t)
	rt := newWireRuntime(t, addr)

	// Recv returns what one read delivers; Peek(7) first waits until the
	// server's whole write is buffered, so the result does not depend on how
	// TCP splits it
	cases := map[string]string{
		// previously a Go slice wrapper; now a Uint8Array with the exact bytes
		`conn.Peek(7); const d = conn.Recv(64); return [d instanceof Uint8Array, hex(d)].join();`: "true,ff008041" + "42c328",
		`const d = conn.RecvFull(7); return [d instanceof Uint8Array, hex(d)].join();`:            "true,ff008041" + "42c328",
		`const d = conn.RecvFull(2); return hex(d);`:                                              "ff00",
		// indexing and length keep working
		`conn.Peek(7); const d = conn.Recv(64); return d.length + ':' + d[0] + ':' + d[6];`: "7:255:40",
		// previously returned hexdump output; now plain hex
		`conn.Peek(7); return conn.RecvHex(64);`: "ff00804142c328",
		`return conn.RecvFullHex(7);`:            "ff00804142c328",
		// the previous output is still available
		`conn.Peek(7); return conn.RecvHexdump(64);`: "00000000  ff 00 80 41 42 c3 28                              |...AB.(|\n",
		`return conn.RecvFullHexdump(7);`:            "00000000  ff 00 80 41 42 c3 28                              |...AB.(|\n",
		// RecvString keeps its UTF-8 decoding (invalid sequences become U+FFFD)
		`conn.Peek(7); const s = conn.RecvString(64); return Array.from(s).map(c => c.charCodeAt(0).toString(16)).join(' ');`: "fffd 0 fffd 41 42 fffd 28",
		// received bytes can be passed straight back to Go functions
		`conn.Peek(7); return new bytes.Buffer(conn.Recv(64)).Hex();`: "ff00804142c328",
	}
	for code, want := range cases {
		got, _ := runWire(t, rt, received, code)
		require.Equal(t, want, got, code)
	}

	errors := map[string]string{
		`return attempt(() => conn.Recv(-1));`:          "receive size cannot be negative",
		`return attempt(() => conn.RecvFull(1 << 30));`: "exceeds",
	}
	for code, msg := range errors {
		got, _ := runWire(t, rt, received, code)
		require.Contains(t, got, msg, code)
	}
}

// scriptedServer runs handler for every accepted connection and returns the
// listen address.
func scriptedServer(t *testing.T, handler func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				handler(c)
			}()
		}
	}()
	return ln.Addr().String()
}

// writeChunks writes each chunk with a pause, so they arrive in separate reads.
func writeChunks(c net.Conn, chunks ...string) {
	for _, chunk := range chunks {
		_, _ = c.Write([]byte(chunk))
		time.Sleep(60 * time.Millisecond)
	}
	// keep the connection open so reads time out instead of ending
	time.Sleep(2 * time.Second)
}

func runScript(t *testing.T, rt *goja.Runtime, code string) string {
	t.Helper()
	v, err := rt.RunString(`(function(){ const conn = net.Open('tcp', ADDR); try { ` + code + ` } finally { conn.Close(); } })()`)
	require.NoError(t, err, code)
	return v.String()
}

func TestNetConnBufferedReads(t *testing.T) {
	cases := []struct {
		name   string
		chunks []string
		code   string
		want   string
	}{
		{
			name:   "RecvUntil across packets, then RecvExactly",
			chunks: []string{"HTTP/1.1 200 OK\r\nCont", "ent-Length: 5\r\n\r\nhel", "lo"},
			code: `const head = String.fromCharCode(...conn.RecvUntil('\r\n\r\n'));
				const body = String.fromCharCode(...conn.RecvExactly(5));
				return [head, body, conn.Buffered()].join('|');`,
			want: "HTTP/1.1 200 OK\r\nContent-Length: 5|hello|0",
		},
		{
			name:   "multi-byte delimiter split across packets",
			chunks: []string{"head\r\n\r", "\nbody"},
			code: `const head = String.fromCharCode(...conn.RecvUntil('\r\n\r\n'));
				return [head, String.fromCharCode(...conn.RecvExactly(4))].join('|');`,
			want: "head|body",
		},
		{
			name:   "binary delimiter split across packets",
			chunks: []string{"\x05\xfe\x53", "\x4d\x42\x07"},
			code:   `const before = conn.RecvUntil([0xfe, 0x53, 0x4d, 0x42]); return [Array.from(before).join(), conn.RecvExactly(1)[0]].join('|');`,
			want:   "5|7",
		},
		{
			name:   "delimiter split across packets",
			chunks: []string{"abc\r", "\ndef\r\n"},
			code:   `return [conn.RecvLine(), conn.RecvLine()].join('|');`,
			want:   "abc|def",
		},
		{
			name:   "bytes after a line are kept for every other read",
			chunks: []string{"line1\r\nREST-OF-DATA"},
			// Peek waits until the rest has arrived, so Buffered does not depend on
			// how TCP split the write
			code: `const line = conn.RecvLine();
				conn.Peek(12);
				const buffered = conn.Buffered();
				const four = String.fromCharCode(...conn.RecvFull(4));
				const rest = conn.RecvString(64);
				return [line, buffered, four, rest].join('|');`,
			want: "line1|12|REST|-OF-DATA",
		},
		{
			name:   "RecvLine accepts a bare newline",
			chunks: []string{"one\ntwo\r\n"},
			code:   `return [conn.RecvLine(), conn.RecvLine()].join('|');`,
			want:   "one|two",
		},
		{
			name:   "binary delimiter",
			chunks: []string{"\x01\x02\x00\x00\x03"},
			code:   `const d = conn.RecvUntil([0, 0]); return [Array.from(d).join(), conn.Buffered()].join('|');`,
			want:   "1,2|1",
		},
		{
			name:   "Peek does not consume",
			chunks: []string{"ab", "cd"},
			code: `const p = String.fromCharCode(...conn.Peek(3));
				const r = String.fromCharCode(...conn.RecvExactly(4));
				return [p, r].join('|');`,
			want: "abc|abcd",
		},
		{
			name:   "Expect returns the earliest match",
			chunks: []string{"Welcome\r\n", "login: "},
			code: `const r = conn.Expect('Password: ', 'login: ');
				return [r.Index, JSON.stringify(r.Match), JSON.stringify(r.Before), conn.Buffered()].join('|');`,
			want: `1|"login: "|"Welcome\r\n"|0`,
		},
		{
			name:   "Expect capture groups",
			chunks: []string{"220 FTP server ready\r\n331"},
			code:   `const r = conn.Expect('^220[ -](.*)\\r\\n'); return [r.Groups[0], conn.Buffered()].join('|');`,
			want:   "FTP server ready|3",
		},
		{
			name:   "Expect matches bytes as latin1",
			chunks: []string{"\x00\xff\x41\x80"},
			code: `const r = conn.Expect('\\xffA');
				return [r.Match.length, r.Match.charCodeAt(0), r.Before.charCodeAt(0), conn.RecvExactly(1)[0]].join('|');`,
			want: "2|255|0|128",
		},
		{
			name:   "RecvFrame TPKT split across packets, then the next frame",
			chunks: []string{"\x03\x00", "\x00\x07AB", "C\x03\x00\x00\x05Z"},
			code: `const a = String.fromCharCode(...conn.RecvFrame('>H', { Offset: 2, HeaderSize: 4, IncludesHeader: true, Magic: [3, 0] }));
				const b = conn.RecvFrame('>H', { Offset: 2, HeaderSize: 4, IncludesHeader: true });
				return [JSON.stringify(a), b.length, String.fromCharCode(b[4]), conn.Buffered()].join('|');`,
			want: `"\u0003\u0000\u0000\u0007ABC"|5|Z|0`,
		},
		{
			name:   "RecvFrame length that excludes the header (SSH packet)",
			chunks: []string{"\x00\x00\x00\x03xyz\x00\x00\x00\x00"},
			code: `const a = conn.RecvFrame('>I'); const b = conn.RecvFrame('>I');
				return [a.length, String.fromCharCode(...a.subarray(4)), b.length].join('|');`,
			want: "7|xyz|4",
		},
		{
			name:   "RecvFrame 24-bit NetBIOS length after a type byte",
			chunks: []string{"\x00\x00\x00\x04\xfeSMBtail"},
			code:   `const f = conn.RecvFrame('u24be', { Offset: 1 }); return [f.length, f[4], conn.Buffered()].join('|');`,
			want:   "8|254|4",
		},
		{
			name:   "RecvFrame DCE/RPC fragment length inside a 16 byte header",
			chunks: []string{"\x05\x00\x0c\x03\x10\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00", "ABCDEF"},
			code: `const f = conn.RecvFrame('<H', { Offset: 8, HeaderSize: 16, IncludesHeader: true });
				return [f.length, String.fromCharCode(...f.subarray(16)), conn.Buffered()].join('|');`,
			want: "20|ABCD|2",
		},
		{
			name:   "RecvFrame Adjust for lengths counted from elsewhere",
			chunks: []string{"\x01\x00\x02hi!"},
			// a 3 byte header whose length omits a 1 byte trailer
			code: `const f = conn.RecvFrame('>H', { Offset: 1, Adjust: 1 }); return [f.length, String.fromCharCode(...f.subarray(3))].join('|');`,
			want: "6|hi!",
		},
		{
			name:   "Expect prefers the pattern matching earliest in the data",
			chunks: []string{"xx b yy a"},
			code:   `return conn.Expect('a', 'b').Index;`,
			want:   "1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := scriptedServer(t, func(c net.Conn) { writeChunks(c, tc.chunks...) })
			rt := newWireRuntime(t, addr)
			require.Equal(t, tc.want, runScript(t, rt, tc.code))
		})
	}
}

func TestNetConnBufferedReadErrorsKeepData(t *testing.T) {
	cases := []struct {
		name   string
		chunks []string
		code   string
		want   string
	}{
		{
			name:   "RecvExactly times out and keeps what arrived",
			chunks: []string{"abc"},
			code: `conn.SetTimeoutMs(300);
				const err = attempt(() => conn.RecvExactly(5));
				return [err.includes('received 3 of 5 bytes before the timeout'), String.fromCharCode(...conn.Recv(10))].join('|');`,
			want: "true|abc",
		},
		{
			name:   "RecvUntil times out and keeps what arrived",
			chunks: []string{"partial"},
			code: `conn.SetTimeoutMs(300);
				const err = attempt(() => conn.RecvUntil('\n'));
				return [err.includes('not found before the timeout (7 bytes received are kept)'), conn.RecvString(64)].join('|');`,
			want: "true|partial",
		},
		{
			name:   "RecvUntil stops at maxBytes",
			chunks: []string{strings.Repeat("A", 100)},
			code:   `return attempt(() => conn.RecvUntil('\n', 10));`,
			want:   "GoError: delimiter \"\\n\" not found in the first 10 bytes",
		},
		{
			name:   "Expect times out and keeps data",
			chunks: []string{"banner"},
			code: `conn.SetTimeoutMs(300);
				const err = attempt(() => conn.Expect('login: '));
				return [err.includes('no pattern matched before the timeout (6 bytes received are kept)'), conn.Buffered()].join('|');`,
			want: "true|6",
		},
		{
			name:   "invalid input",
			chunks: []string{"x"},
			code: `return [
					attempt(() => conn.Expect('(')).includes('pattern 0'),
					attempt(() => conn.Expect()).includes('at least one pattern'),
					attempt(() => conn.RecvUntil('')).includes('delimiter cannot be empty'),
					attempt(() => conn.RecvExactly(-1)).includes('cannot be negative'),
					attempt(() => conn.Peek(1 << 30)).includes('exceeds'),
				].join('|');`,
			want: "true|true|true|true|true",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := scriptedServer(t, func(c net.Conn) { writeChunks(c, tc.chunks...) })
			rt := newWireRuntime(t, addr)
			require.Equal(t, tc.want, runScript(t, rt, tc.code))
		})
	}

	t.Run("reads after the peer closes return the buffered data", func(t *testing.T) {
		addr := scriptedServer(t, func(c net.Conn) { _, _ = c.Write([]byte("bye\r\nlast")) })
		rt := newWireRuntime(t, addr)
		require.Equal(t, "bye|last|true", runScript(t, rt, `
			const line = conn.RecvLine();
			const rest = conn.RecvFullString(0);
			const closed = attempt(() => conn.RecvLine()).includes('the connection was closed');
			return [line, rest, closed].join('|');`))
	})
}

// testCertificate returns a self-signed certificate and its PEM encoding.
func testCertificate(t *testing.T, commonName string, dnsNames ...string) (tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	require.NoError(t, err)
	return cert, certPEM, keyPEM
}

// clientHello is what a TLS test server saw from the client.
type clientHello struct {
	mu         sync.Mutex
	serverName string
	alpn       []string
	clientCN   string
}

// tlsEchoServer accepts TLS connections, echoes 4 bytes and records the
// client hello and client certificate.
func tlsEchoServer(t *testing.T, configure func(*tls.Config)) (string, *clientHello, tls.Certificate) {
	t.Helper()
	cert, _, _ := testCertificate(t, "nuclei-test", "nuclei.test")
	seen := &clientHello{}
	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		seen.mu.Lock()
		seen.serverName, seen.alpn = hello.ServerName, append([]string(nil), hello.SupportedProtos...)
		seen.mu.Unlock()
		return nil, nil
	}
	if configure != nil {
		configure(config)
	}
	addr := scriptedServer(t, func(c net.Conn) {
		tc := tls.Server(c, config)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			return
		}
		if peers := tc.ConnectionState().PeerCertificates; len(peers) > 0 {
			seen.mu.Lock()
			seen.clientCN = peers[0].Subject.CommonName
			seen.mu.Unlock()
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(tc, buf); err == nil {
			_, _ = tc.Write(buf)
		}
	})
	return addr, seen, cert
}

func TestOpenTLSOptionsAndInfo(t *testing.T) {
	t.Run("defaults and certificate details", func(t *testing.T) {
		addr, _, cert := tlsEchoServer(t, nil)
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`(function(){
			const conn = net.OpenTLS('tcp', ADDR);
			const info = conn.TLSInfo();
			const leaf = info.PeerCertificates[0];
			conn.Send('ping');
			const echo = String.fromCharCode(...conn.RecvExactly(4));
			conn.Close();
			return [info.Version, leaf.Subject, leaf.DNSNames.join(), leaf.SHA256, leaf.PEM.startsWith('-----BEGIN CERTIFICATE-----'), echo].join('|');
		})()`)
		require.NoError(t, err)
		sum := sha256.Sum256(cert.Certificate[0])
		require.Equal(t, "TLS 1.3|CN=nuclei-test|nuclei.test|"+hex.EncodeToString(sum[:])+"|true|ping", got.String())
	})

	t.Run("ALPN and server name are sent", func(t *testing.T) {
		addr, seen, _ := tlsEchoServer(t, nil)
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`(function(){
			const conn = net.OpenTLS('tcp', ADDR, { ServerName: 'custom.sni', ALPN: ['h2'] });
			const info = conn.TLSInfo();
			conn.Close();
			return [info.ALPN, info.ServerName].join('|');
		})()`)
		require.NoError(t, err)
		require.Equal(t, "h2|custom.sni", got.String())
		seen.mu.Lock()
		defer seen.mu.Unlock()
		require.Equal(t, "custom.sni", seen.serverName, "the server must receive the requested SNI")
		require.Equal(t, []string{"h2"}, seen.alpn)
	})

	t.Run("server name is kept for hostname targets", func(t *testing.T) {
		// the dialer replaces the server name with a hostname target unless
		// it is passed through the context
		addr, seen, _ := tlsEchoServer(t, nil)
		_, port, err := net.SplitHostPort(addr)
		require.NoError(t, err)
		rt := newWireRuntime(t, net.JoinHostPort("localhost", port))
		skipUnlessLocalhostResolves(t)
		_, err = rt.RunString(`net.OpenTLS('tcp', ADDR, { ServerName: 'custom.sni' }).Close()`)
		require.NoError(t, err)
		seen.mu.Lock()
		require.Equal(t, "custom.sni", seen.serverName)
		seen.mu.Unlock()

		_, err = rt.RunString(`net.OpenTLS('tcp', ADDR).Close()`)
		require.NoError(t, err)
		seen.mu.Lock()
		require.Equal(t, "localhost", seen.serverName, "without options the target hostname is the server name")
		seen.mu.Unlock()
	})

	t.Run("TLS versions", func(t *testing.T) {
		addr, _, _ := tlsEchoServer(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`(function(){
			const c12 = net.OpenTLS('tcp', ADDR, { MaxVersion: '1.2' });
			const v = c12.TLSInfo().Version;
			c12.Close();
			return [v, attempt(() => net.OpenTLS('tcp', ADDR, { MinVersion: '1.3' }))].join('|');
		})()`)
		require.NoError(t, err)
		require.Contains(t, got.String(), "TLS 1.2|")
		require.Contains(t, got.String(), "protocol version")
	})

	t.Run("certificate verification is opt in", func(t *testing.T) {
		addr, _, _ := tlsEchoServer(t, nil)
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`[
			attempt(() => net.OpenTLS('tcp', ADDR).Close()),
			attempt(() => net.OpenTLS('tcp', ADDR, { VerifyCertificate: true, ServerName: 'nuclei.test' })),
		].join('|')`)
		require.NoError(t, err)
		parts := strings.SplitN(got.String(), "|", 2)
		require.Equal(t, "no error", parts[0])
		require.Contains(t, parts[1], "certificate", "a self-signed certificate must fail verification")
	})

	t.Run("client certificate", func(t *testing.T) {
		addr, seen, _ := tlsEchoServer(t, func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert })
		_, certPEM, keyPEM := testCertificate(t, "client-1")
		rt := newWireRuntime(t, addr)
		require.NoError(t, rt.Set("CERT", certPEM))
		require.NoError(t, rt.Set("KEY", keyPEM))
		got, err := rt.RunString(`(function(){
			const conn = net.OpenTLS('tcp', ADDR, { ClientCertificate: CERT, ClientKey: KEY });
			conn.Send('ping');
			const echo = String.fromCharCode(...conn.RecvExactly(4));
			conn.Close();
			return echo;
		})()`)
		require.NoError(t, err)
		require.Equal(t, "ping", got.String())
		seen.mu.Lock()
		require.Equal(t, "client-1", seen.clientCN)
		seen.mu.Unlock()

		// without a certificate the server rejects the connection
		got, err = rt.RunString(`attempt(() => {
			const conn = net.OpenTLS('tcp', ADDR);
			conn.Send('ping');
			conn.RecvExactly(4);
		})`)
		require.NoError(t, err)
		require.NotEqual(t, "no error", got.String())
	})

	t.Run("invalid options", func(t *testing.T) {
		addr, _, _ := tlsEchoServer(t, nil)
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`[
			attempt(() => net.OpenTLS('tcp', ADDR, { MinVersion: '2.0' })).includes('invalid TLS version "2.0" for MinVersion'),
			attempt(() => net.OpenTLS('tcp', ADDR, { MinVersion: '1.3', MaxVersion: '1.2' })).includes('lower than MinVersion'),
			attempt(() => net.OpenTLS('tcp', ADDR, { ClientCertificate: 'x', ClientKey: 'y' })).includes('invalid client certificate'),
			attempt(() => net.OpenTLS('tcp', ADDR, {}, {})).includes('at most one TLS options object'),
		].join('|')`)
		require.NoError(t, err)
		require.Equal(t, "true|true|true|true", got.String())
	})
}

func TestUpgradeTLS(t *testing.T) {
	cert, _, _ := testCertificate(t, "starttls", "mail.nuclei.test")
	starttlsServer := func(t *testing.T, readyLine string) string {
		return scriptedServer(t, func(c net.Conn) {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Write([]byte("220 mail.nuclei.test ESMTP\r\n"))
			line, err := bufio.NewReader(c).ReadString('\n')
			if err != nil || line != "STARTTLS\r\n" {
				return
			}
			_, _ = c.Write([]byte(readyLine))
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tc.Handshake(); err != nil {
				return
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(tc, buf); err == nil {
				_, _ = tc.Write(buf)
			}
		})
	}

	t.Run("STARTTLS flow", func(t *testing.T) {
		rt := newWireRuntime(t, starttlsServer(t, "220 Ready to start TLS\r\n"))
		require.Equal(t, "220 mail.nuclei.test ESMTP|220 Ready to start TLS|true|TLS 1.3|CN=starttls|ping", runScript(t, rt, `
			const banner = conn.RecvLine();
			conn.Send('STARTTLS\r\n');
			const ready = conn.RecvLine();
			const plain = attempt(() => conn.TLSInfo()).includes('does not use TLS');
			conn.UpgradeTLS();
			const info = conn.TLSInfo();
			conn.Send('ping');
			const echo = String.fromCharCode(...conn.RecvExactly(4));
			return [banner, ready, plain, info.Version, info.PeerCertificates[0].Subject, echo].join('|');`))
	})

	t.Run("unread data blocks the upgrade", func(t *testing.T) {
		rt := newWireRuntime(t, starttlsServer(t, "220 Ready\r\nEXTRA"))
		got := runScript(t, rt, `
			conn.RecvLine();
			conn.Send('STARTTLS\r\n');
			conn.RecvLine();
			conn.SetTimeoutMs(300);
			conn.Peek(5);
			return attempt(() => conn.UpgradeTLS());`)
		require.Contains(t, got, "5 received bytes have not been read")
	})

	t.Run("upgrading twice fails", func(t *testing.T) {
		rt := newWireRuntime(t, starttlsServer(t, "220 Ready\r\n"))
		got := runScript(t, rt, `
			conn.RecvLine();
			conn.Send('STARTTLS\r\n');
			conn.RecvLine();
			conn.UpgradeTLS();
			return attempt(() => conn.UpgradeTLS());`)
		require.Contains(t, got, "already uses TLS")
	})
}

// udpResponder answers every packet with prefix followed by the packet.
func udpResponder(t *testing.T, prefix string) (string, <-chan []byte) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	received := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			received <- append([]byte(nil), buf[:n]...)
			_, _ = pc.WriteTo(append([]byte(prefix), buf[:n]...), from)
		}
	}()
	return pc.LocalAddr().String(), received
}

func TestListenUDP(t *testing.T) {
	t.Run("send to and receive from", func(t *testing.T) {
		addr, received := udpResponder(t, "ECHO:")
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`(function(){
			const udp = net.ListenUDP();
			udp.SendTo([0xde, 0xad, 0xff], ADDR);
			const p = udp.RecvFrom(64);
			udp.Close();
			return [p.Data instanceof Uint8Array, String.fromCharCode(...p.Data.subarray(0, 5)), Array.from(p.Data.subarray(5)).join(), p.Address === ADDR].join('|');
		})()`)
		require.NoError(t, err)
		require.Equal(t, "true|ECHO:|222,173,255|true", got.String())
		require.Equal(t, []byte{0xde, 0xad, 0xff}, <-received)
	})

	t.Run("replies from several hosts on one socket", func(t *testing.T) {
		one, _ := udpResponder(t, "ONE")
		two, _ := udpResponder(t, "TWO")
		rt := newWireRuntime(t, one)
		require.NoError(t, rt.Set("ADDR2", two))
		got, err := rt.RunString(`(function(){
			const udp = net.ListenUDP();
			udp.SendTo('x', ADDR);
			udp.SendTo('x', ADDR2);
			const replies = [udp.RecvFrom(64), udp.RecvFrom(64)];
			udp.Close();
			return replies.map(p => (p.Address === ADDR ? 'addr1:' : 'addr2:') + String.fromCharCode(...p.Data)).sort().join('|');
		})()`)
		require.NoError(t, err)
		require.Equal(t, "addr1:ONEx|addr2:TWOx", got.String())
	})

	// a packet longer than N is cut to N and still reports its sender
	t.Run("RecvFrom caps the data at N", func(t *testing.T) {
		addr, _ := udpResponder(t, "ECHO:")
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`(function(){
			const udp = net.ListenUDP();
			udp.SendTo('abcdefghij', ADDR);
			const p = udp.RecvFrom(8);
			udp.Close();
			return [p.Data.length, String.fromCharCode(...p.Data), p.Address === ADDR].join('|');
		})()`)
		require.NoError(t, err)
		require.Equal(t, "8|ECHO:abc|true", got.String())
	})

	t.Run("scoped IPv6 addresses keep their zone", func(t *testing.T) {
		newWireRuntime(t, "127.0.0.1:1")
		u := &UDPConn{executionID: "net-wire-" + t.Name()}
		addr, err := u.resolve("[fe80::1%eth0]:5353")
		require.NoError(t, err)
		require.Equal(t, "fe80::1", addr.IP.String())
		require.Equal(t, "eth0", addr.Zone)
		require.Equal(t, 5353, addr.Port)
		require.Equal(t, "[fe80::1%eth0]:5353", addr.String())

		for host, zone := range map[string]string{"fe80::1": "", "[::1]": "", "127.0.0.1": ""} {
			bare, got := splitZone(strings.Trim(host, "[]"))
			require.Equal(t, strings.Trim(host, "[]"), bare)
			require.Equal(t, zone, got)
		}
		// a percent sign elsewhere is not a zone
		bare, zoneOf := splitZone("a%b")
		require.Equal(t, "a%b", bare)
		require.Empty(t, zoneOf)
	})

	t.Run("hostname targets are resolved", func(t *testing.T) {
		addr, received := udpResponder(t, "")
		_, port, _ := net.SplitHostPort(addr)
		rt := newWireRuntime(t, net.JoinHostPort("localhost", port))
		skipUnlessLocalhostResolves(t)
		_, err := rt.RunString(`net.ListenUDP().SendTo('hi', ADDR)`)
		require.NoError(t, err)
		select {
		case data := <-received:
			require.Equal(t, "hi", string(data))
		case <-time.After(3 * time.Second):
			t.Fatal("packet sent to localhost was not received")
		}
	})

	t.Run("errors", func(t *testing.T) {
		addr, _ := udpResponder(t, "")
		rt := newWireRuntimeWith(t, addr, &types.Options{ExcludeTargets: []string{"127.0.0.2"}})
		got, err := rt.RunString(`(function(){
			const udp = net.ListenUDP();
			udp.SetTimeoutMs(200);
			const out = [
				attempt(() => udp.RecvFrom(64)).includes('no packet received before the timeout'),
				attempt(() => udp.SendTo('x', '127.0.0.2:9')).includes('not allowed by network policy'),
				attempt(() => udp.SendTo('x', 'no-port')).includes('invalid address'),
				attempt(() => udp.SendTo('x', '127.0.0.1:99999')).includes('invalid port'),
				attempt(() => udp.SendTo([256], ADDR)).includes('out of byte range'),
				attempt(() => udp.RecvFrom(1 << 30)).includes('exceeds'),
			];
			udp.Close();
			out.push(attempt(() => udp.SendTo('x', ADDR)).includes('no connection'));
			return out.join('|');
		})()`)
		require.NoError(t, err)
		require.Equal(t, "true|true|true|true|true|true|true", got.String())
	})

	t.Run("refused when a proxy is configured", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		rt.SetContextValue("proxyURL", "http://127.0.0.1:8080")
		got, err := rt.RunString(`attempt(() => net.ListenUDP())`)
		require.NoError(t, err)
		require.Contains(t, got.String(), "packets would bypass the proxy")

		socks := newWireRuntimeWith(t, "127.0.0.1:1", &types.Options{ExecutionId: "net-wire-socks-" + t.Name(), AliveSocksProxy: "socks5://127.0.0.1:1080"})
		got, err = socks.RunString(`attempt(() => net.ListenUDP())`)
		require.NoError(t, err)
		require.Contains(t, got.String(), "packets would bypass the proxy")
	})

	t.Run("closed when the script ends", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		ctx, cancel := context.WithCancel(context.Background())
		rt.SetContext(ctx)
		local, err := rt.RunString(`net.ListenUDP('127.0.0.1:0').LocalAddress()`)
		require.NoError(t, err)
		cancel()
		require.Eventually(t, func() bool {
			pc, err := net.ListenPacket("udp", local.String())
			if err != nil {
				return false
			}
			_ = pc.Close()
			return true
		}, 3*time.Second, 50*time.Millisecond, "the socket must be released after the script ends")
	})
}

// raceServer reads newline terminated payloads and records when the first
// and the final byte of each one arrived.
type raceServer struct {
	mu     sync.Mutex
	first  []time.Time
	last   []time.Time
	served atomic.Int32
}

func newRaceServer(t *testing.T) (string, *raceServer) {
	t.Helper()
	rs := &raceServer{}
	addr := scriptedServer(t, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1)
		var first time.Time
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
			if first.IsZero() {
				first = time.Now()
			}
			if buf[0] == '\n' {
				break
			}
		}
		last := time.Now()
		n := rs.served.Add(1)
		rs.mu.Lock()
		rs.first, rs.last = append(rs.first, first), append(rs.last, last)
		rs.mu.Unlock()
		_, _ = fmt.Fprintf(c, "OK %d\n", n)
	})
	return addr, rs
}

func TestRace(t *testing.T) {
	t.Run("last byte synchronization", func(t *testing.T) {
		var eventsMu sync.Mutex
		var events []string
		raceHook = func(event string, _ int) {
			eventsMu.Lock()
			events = append(events, event)
			eventsMu.Unlock()
		}
		t.Cleanup(func() { raceHook = nil })
		addr, rs := newRaceServer(t)
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`(function(){
			const results = net.Race('tcp', ADDR, ['redeem-coupon\n'], { Count: 20 });
			const replies = results.map(r => String.fromCharCode(...r.Data).trim());
			return [results.length, results.every((r, i) => r.Index === i && r.Error === ''),
				new Set(replies).size, replies.every(r => r.startsWith('OK ')),
				results.every(r => r.FirstByteMs >= 0 && r.SentMs >= 0)].join('|');
		})()`)
		require.NoError(t, err)
		require.Equal(t, "20|true|20|true|true", got.String())

		// every connection sent all but its last byte before any last byte was released
		eventsMu.Lock()
		require.Len(t, events, 40)
		for i, event := range events {
			if i < 20 {
				require.Equal(t, "head", event, "event %d", i)
			} else {
				require.Equal(t, "release", event, "event %d", i)
			}
		}
		eventsMu.Unlock()

		// every connection delivered its final bytes; how close together they
		// arrive depends on the machine, so it is not asserted here
		rs.mu.Lock()
		defer rs.mu.Unlock()
		require.Len(t, rs.last, 20)
	})

	t.Run("servers that keep connections open", func(t *testing.T) {
		// like Redis or HTTP keep-alive: reply, then keep the connection open
		addr := scriptedServer(t, func(c net.Conn) {
			buf := make([]byte, 64)
			if _, err := c.Read(buf); err != nil {
				return
			}
			_, _ = c.Write([]byte(":1\r\n"))
			time.Sleep(4 * time.Second)
		})
		rt := newWireRuntime(t, addr)
		start := time.Now()
		got, err := rt.RunString(`net.Race('tcp', ADDR, ['INCR x\r\n'], { Count: 5, TimeoutMs: 6000 }).map(r => String.fromCharCode(...r.Data).trim() + r.Error).join('|')`)
		require.NoError(t, err)
		require.Equal(t, ":1|:1|:1|:1|:1", got.String())
		// the server holds the connection for 4s and the timeout is 6s: finishing
		// well before both means reading stopped when the response paused
		require.Less(t, time.Since(start), 3500*time.Millisecond, "reading stops once the response pauses")

		// IdleMs -1 reads until the timeout instead
		start = time.Now()
		_, err = rt.RunString(`net.Race('tcp', ADDR, ['INCR x\r\n'], { Count: 2, TimeoutMs: 800, IdleMs: -1 })`)
		require.NoError(t, err)
		require.GreaterOrEqual(t, time.Since(start), 700*time.Millisecond)
	})

	t.Run("one payload per connection", func(t *testing.T) {
		addr, _ := newRaceServer(t)
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`net.Race('tcp', ADDR, ['a\n', new Uint8Array([0x62, 0x0a]), [0x63, 0x0a]], { Mode: 'simultaneous' }).length`)
		require.NoError(t, err)
		require.Equal(t, int64(3), got.ToInteger())
	})

	t.Run("TLS", func(t *testing.T) {
		addr, _, _ := tlsEchoServer(t, nil)
		rt := newWireRuntime(t, addr)
		got, err := rt.RunString(`net.Race('tcp', ADDR, ['ping'], { Count: 3, TLS: true }).map(r => String.fromCharCode(...r.Data) + r.Error).join('|')`)
		require.NoError(t, err)
		require.Equal(t, "ping|ping|ping", got.String())
	})

	t.Run("connection failures are reported per result", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		closedAddr := ln.Addr().String()
		_ = ln.Close()
		rt := newWireRuntime(t, closedAddr)
		got, err := rt.RunString(`net.Race('tcp', ADDR, ['x'], { Count: 2, TimeoutMs: 500 }).map(r => r.Error !== '' && r.Data.length === 0).join('|')`)
		require.NoError(t, err)
		require.Equal(t, "true|true", got.String())
	})

	t.Run("invalid input", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		got, err := rt.RunString(`[
			attempt(() => net.Race('udp', ADDR, ['x'])).includes('tcp only'),
			attempt(() => net.Race('tcp', ADDR, [])).includes('at least one payload'),
			attempt(() => net.Race('tcp', ADDR, ['x'], { Count: 101 })).includes('at most 100 connections'),
			attempt(() => net.Race('tcp', ADDR, ['a', 'b'], { Count: 3 })).includes('must match the number of payloads'),
			attempt(() => net.Race('tcp', ADDR, ['x'], { Mode: 'fast' })).includes('unknown race mode'),
			attempt(() => net.Race('tcp', ADDR, [[256]])).includes('payload 0'),
		].join('|')`)
		require.NoError(t, err)
		require.Equal(t, "true|true|true|true|true|true", got.String())
	})
}

func TestListen(t *testing.T) {
	t.Run("binds the address it checked", func(t *testing.T) {
		// a name that answers loopback when checked must not be resolved
		// again at bind time, where it could answer another address
		orig := resolveListenAddr
		t.Cleanup(func() { resolveListenAddr = orig })
		resolveListenAddr = func(network, address string) (*net.TCPAddr, error) {
			if address == "rebind.invalid:0" {
				return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil
			}
			return orig(network, address)
		}
		rt := newWireRuntime(t, "127.0.0.1:1")
		got, err := rt.RunString(`(function(){
			const tcp = net.Listen('tcp', 'rebind.invalid:0');
			const udp = net.ListenUDP('rebind.invalid:0');
			const ok = tcp.Address().startsWith('127.0.0.1:') && udp.LocalAddress().startsWith('127.0.0.1:');
			tcp.Close();
			udp.Close();
			return ok;
		})()`)
		require.NoError(t, err)
		require.Equal(t, "true", got.String())
	})

	t.Run("accepts a callback from the target", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		// the "target": connects back to the port the script announces
		require.NoError(t, rt.Set("triggerCallback", func(port int) {
			go func() {
				c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte("uid=0(root)\n"))
				buf := make([]byte, 3)
				_, _ = io.ReadFull(c, buf)
			}()
		}))
		got, err := rt.RunString(`(function(){
			const listener = net.Listen('tcp', '127.0.0.1:0');
			triggerCallback(listener.Port());
			const conn = listener.Accept();
			const line = conn.RecvLine();
			conn.Send('bye');
			const from = conn.RemoteAddress().startsWith('127.0.0.1:');
			conn.Close();
			listener.Close();
			return [line, from, listener.Address() === ''].join('|');
		})()`)
		require.NoError(t, err)
		require.Equal(t, "uid=0(root)|true|true", got.String())
	})

	t.Run("accept times out", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		got, err := rt.RunString(`(function(){
			const listener = net.Listen('tcp', '127.0.0.1:0');
			listener.SetTimeoutMs(200);
			return attempt(() => listener.Accept());
		})()`)
		require.NoError(t, err)
		require.Contains(t, got.String(), "no connection accepted before the timeout")
	})

	t.Run("closed when the script ends", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		ctx, cancel := context.WithCancel(context.Background())
		rt.SetContext(ctx)
		addr, err := rt.RunString(`net.Listen('tcp', '127.0.0.1:0').Address()`)
		require.NoError(t, err)
		cancel()
		require.Eventually(t, func() bool {
			conn, err := net.DialTimeout("tcp", addr.String(), 200*time.Millisecond)
			if err == nil {
				// the listener was still open: do not leak the probe
				_ = conn.Close()
			}
			return err != nil
		}, 3*time.Second, 50*time.Millisecond, "the listener must close after the script ends")
	})

	t.Run("accepted connections close when the script ends", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rt.SetContext(ctx)
		port, err := rt.RunString(`var accepting = net.Listen('tcp', '127.0.0.1:0'); accepting.Port()`)
		require.NoError(t, err)
		client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port.String()))
		require.NoError(t, err)
		defer func() { _ = client.Close() }()
		_, err = rt.RunString(`var accepted = accepting.Accept()`)
		require.NoError(t, err)
		cancel()
		// the script never closed the connection: the end of the script does
		require.NoError(t, client.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err = client.Read(make([]byte, 1))
		require.Error(t, err)
		var netErr net.Error
		require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the connection stayed open: %v", err)
	})

	// listeners on every interface expose a port to the network
	t.Run("wide binds need local access", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		got, err := rt.RunString(`['0.0.0.0:0', ':0', '[::]:0', '192.0.2.1:0'].map(a => attempt(() => net.Listen('tcp', a)).includes('-allow-local-file-access')).join('|')`)
		require.NoError(t, err)
		require.Equal(t, "true|true|true|true", got.String())
		got, err = rt.RunString(`attempt(() => net.Listen('tcp', '127.0.0.1:0').Close())`)
		require.NoError(t, err)
		require.Equal(t, "no error", got.String())
		got, err = rt.RunString(`attempt(() => net.Listen('tcp', '[::1]:0').Close())`)
		require.NoError(t, err)
		require.True(t, got.String() == "no error" || strings.Contains(got.String(), "address"), "got %q", got)

		// ListenUDP follows the same rule for an explicit address; no
		// address keeps the any-interface client socket SendTo needs
		got, err = rt.RunString(`['0.0.0.0:0', ':0', '[::]:0', '192.0.2.1:0'].map(a => attempt(() => net.ListenUDP(a)).includes('-allow-local-file-access')).join('|')`)
		require.NoError(t, err)
		require.Equal(t, "true|true|true|true", got.String())
		got, err = rt.RunString(`[() => net.ListenUDP().Close(), () => net.ListenUDP('').Close(), () => net.ListenUDP('127.0.0.1:0').Close()].map(attempt).join('|')`)
		require.NoError(t, err)
		require.Equal(t, "no error|no error|no error", got.String())

		allowed := newWireRuntimeWith(t, "127.0.0.1:1", &types.Options{ExecutionId: "net-wire-listen-lfa", AllowLocalFileAccess: true})
		got, err = allowed.RunString(`attempt(() => net.Listen('tcp', '0.0.0.0:0').Close())`)
		require.NoError(t, err)
		require.Equal(t, "no error", got.String())
		got, err = allowed.RunString(`attempt(() => net.ListenUDP('0.0.0.0:0').Close())`)
		require.NoError(t, err)
		require.Equal(t, "no error", got.String())
	})

	t.Run("refusals", func(t *testing.T) {
		rt := newWireRuntime(t, "127.0.0.1:1")
		got, err := rt.RunString(`attempt(() => net.Listen('udp', '127.0.0.1:0'))`)
		require.NoError(t, err)
		require.Contains(t, got.String(), "use ListenUDP")

		rt.SetContextValue("proxyURL", "http://127.0.0.1:8080")
		got, err = rt.RunString(`attempt(() => net.Listen('tcp', '127.0.0.1:0'))`)
		require.NoError(t, err)
		require.Contains(t, got.String(), "a callback would reveal the scanner's address")
	})
}

func TestNetConnFrameErrorsAndPoll(t *testing.T) {
	t.Run("frame errors keep the received bytes", func(t *testing.T) {
		addr := scriptedServer(t, func(c net.Conn) { writeChunks(c, "\x00\x00\x00\x09abc") })
		rt := newWireRuntime(t, addr)
		got := runScript(t, rt, `conn.SetTimeoutMs(300);
			const errs = [];
			for (const call of [
				() => conn.RecvFrame('>I'),
				() => conn.RecvFrame('>I', { MaxSize: 8 }),
				() => conn.RecvFrame('>I', { IncludesHeader: true, Adjust: -9 }),
				() => conn.RecvFrame('>f'),
				() => conn.RecvFrame('>I', { Offset: 2, HeaderSize: 3 }),
				() => conn.RecvFrame('>I', { HeaderSize: 16, MaxSize: 8 }),
				() => conn.RecvFrame('>H', { Offset: 2, HeaderSize: 4, IncludesHeader: true, Magic: [3, 0] }),
				() => conn.RecvFrame('>I', { Magic: [0, 0, 0, 9, 0x61] }),
			]) { try { call(); errs.push('no error'); } catch (e) { errs.push(String(e)); } }
			return errs.join('\n') + '\n' + conn.Buffered();`)
		lines := strings.Split(got, "\n")
		require.Len(t, lines, 9, got)
		require.Contains(t, lines[0], "frame of 13 bytes: received 7 of 13 bytes before the timeout")
		require.Contains(t, lines[1], "frame length 13 exceeds the maximum of 8 bytes")
		require.Contains(t, lines[2], "frame length 0 is smaller than its 4 byte header")
		require.Contains(t, lines[3], "must be an integer field")
		require.Contains(t, lines[4], "frame HeaderSize 3 is smaller than the length field end (6)")
		require.Contains(t, lines[5], "frame MaxSize 8 is smaller than the 16 byte header")
		// a service that is not speaking the protocol fails fast
		require.Contains(t, lines[6], "data does not start with the frame magic 03 00 (got 00 00)")
		require.Contains(t, lines[7], "frame Magic is longer than the 4 byte header")
		require.Equal(t, "7", lines[8])
	})

	t.Run("Poll", func(t *testing.T) {
		addr := scriptedServer(t, func(c net.Conn) {
			time.Sleep(400 * time.Millisecond)
			_, _ = c.Write([]byte("late"))
			time.Sleep(300 * time.Millisecond)
		})
		rt := newWireRuntime(t, addr)
		got := runScript(t, rt, `const before = conn.Poll(100);
			const after = conn.Poll(2000);
			const buffered = conn.Buffered();
			const data = String.fromCharCode(...conn.RecvExactly(4));
			// the server closes after a pause: Poll reports it, the read fails
			const closed = conn.Poll(2000);
			let read = 'no error';
			try { conn.RecvExactly(1); } catch (e) { read = 'closed'; }
			return [before, after, buffered, data, closed, read].join('|');`)
		require.Equal(t, "false|true|4|late|true|closed", got)
	})

	t.Run("a huge Offset is rejected before the sums wrap", func(t *testing.T) {
		// a Go caller can pass any int; the sum with the field size used to
		// wrap and later slice outside the received data
		c := &NetConn{}
		for _, offset := range []int{math.MaxInt, math.MaxInt - 3} {
			_, err := c.RecvFrame(context.Background(), ">I", FrameOptions{Offset: offset, HeaderSize: 4})
			require.ErrorContains(t, err, "too large", offset)
		}
	})

	t.Run("Poll(0) sees data that is already waiting", func(t *testing.T) {
		addr := scriptedServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("ready"))
			time.Sleep(time.Second)
		})
		rt := newWireRuntime(t, addr)
		require.NoError(t, rt.Set("pause", func(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }))
		got := runScript(t, rt, `const empty = conn.Poll(0);
			let ready = false;
			for (let i = 0; i < 20 && !ready; i++) { ready = conn.Poll(0); if (!ready) pause(50); }
			return [typeof empty, ready, conn.Buffered()].join('|');`)
		require.Equal(t, "boolean|true|5", got)
	})

	t.Run("Poll keeps a saved reset for the next read", func(t *testing.T) {
		client, server := net.Pipe()
		_ = server.Close() // reads on the client now return io.EOF
		c := &NetConn{conn: client, pendingErr: syscall.ECONNRESET}
		defer func() { _ = c.Close() }()
		ready, err := c.Poll(10)
		require.NoError(t, err)
		require.True(t, ready)
		// the reset that arrived with the last data is still reported, not
		// swallowed by Poll and replaced by a plain end of stream
		_, err = c.recv(1)
		require.ErrorIs(t, err, syscall.ECONNRESET)
	})
}

// the zcrypto retry for legacy servers must present the same client
// certificate as the first attempt
func TestZTLSConfigKeepsClientCertificate(t *testing.T) {
	cert, certPEM, keyPEM := testCertificate(t, "client")
	config, err := buildTLSConfig("acme.com", []TLSOptions{{ClientCertificate: certPEM, ClientKey: keyPEM, ALPN: []string{"h2"}, ServerName: "internal.acme.com"}})
	require.NoError(t, err)
	zconfig := ztlsConfig(config)
	require.Len(t, zconfig.Certificates, 1)
	require.Equal(t, cert.Certificate, zconfig.Certificates[0].Certificate)
	require.NotNil(t, zconfig.Certificates[0].PrivateKey)
	require.Equal(t, []string{"h2"}, zconfig.NextProtos)
	require.Equal(t, "internal.acme.com", zconfig.ServerName)

	plain, err := buildTLSConfig("acme.com", nil)
	require.NoError(t, err)
	require.Empty(t, ztlsConfig(plain).Certificates)
}

// a read that cannot hand its data to the script (no runtime in the context)
// fails without losing what the server sent: the next call returns it
func TestFailedConversionKeepsReadData(t *testing.T) {
	noRuntime := context.Background()
	withRuntime := context.WithValue(context.Background(), jsutils.RuntimeContextKey, goja.New()) // nolint: staticcheck

	cases := []struct {
		name string
		feed string
		read func(c *NetConn, ctx context.Context) (goja.Value, error)
		want string
	}{
		{"RecvExactly", "abcdef", func(c *NetConn, ctx context.Context) (goja.Value, error) { return c.RecvExactly(ctx, 4) }, "abcd"},
		{"RecvUntil", "abc\r\ndef", func(c *NetConn, ctx context.Context) (goja.Value, error) {
			return c.RecvUntil(ctx, goja.New().ToValue("\r\n"))
		}, "abc"},
		{"RecvFrame", "\x00\x02abXY", func(c *NetConn, ctx context.Context) (goja.Value, error) { return c.RecvFrame(ctx, ">H") }, "\x00\x02ab"},
		{"RecvFull", "abcd", func(c *NetConn, ctx context.Context) (goja.Value, error) { return c.RecvFull(ctx, 4) }, "abcd"},
		{"Recv", "abcd", func(c *NetConn, ctx context.Context) (goja.Value, error) { return c.Recv(ctx, 4) }, "abcd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = server.Close() }()
			c := &NetConn{conn: client, timeout: time.Second}
			defer func() { _ = c.Close() }()
			go func() { _, _ = server.Write([]byte(tc.feed)) }()

			_, err := tc.read(c, noRuntime)
			require.ErrorContains(t, err, "runtime is not available")

			got, err := tc.read(c, withRuntime)
			require.NoError(t, err)
			data, err := jsutils.ToBytes(got)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(data))
		})
	}
}
