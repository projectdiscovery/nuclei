package httpclientpool

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

// TestVerifyTLS checks -verify-tls: a server whose certificate does not chain
// to the system roots is refused with it, and read without it (the default).
func TestVerifyTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	opts := newTestOptions(t, "test-verify-tls-off")
	client, err := Get(opts, &Configuration{}, "verify-tls-off")
	require.NoError(t, err)
	resp, err := client.Get(server.URL)
	require.NoError(t, err, "without -verify-tls the certificate is not checked")
	_ = resp.Body.Close()

	opts = newTestOptions(t, "test-verify-tls-on")
	opts.VerifyTLS = true
	client, err = Get(opts, &Configuration{}, "verify-tls-on")
	require.NoError(t, err)
	_, err = client.Get(server.URL)
	require.Error(t, err, "with -verify-tls an untrusted certificate is refused")
	require.Contains(t, err.Error(), "could not verify tls certificate")
}

// TestVerifyTLSThroughProxies checks that -verify-tls holds behind an HTTP
// CONNECT proxy, where net/http makes the handshake with TLSClientConfig, and
// behind a SOCKS proxy without a network policy, which has its own TLS dial.
func TestVerifyTLSThroughProxies(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	socksURL, _ := startLocalSOCKS5Proxy(t, nil)
	proxies := map[string]func(*testing.T) (httpProxy, socksProxy string){
		"http connect": func(t *testing.T) (string, string) { return startConnectProxy(t), "" },
		"socks":        func(*testing.T) (string, string) { return "", socksURL },
	}
	for name, start := range proxies {
		t.Run(name, func(t *testing.T) {
			for _, verify := range []bool{false, true} {
				opts := newTestOptions(t, "test-verify-tls-proxy-"+name+map[bool]string{true: "-on", false: "-off"}[verify])
				opts.AliveHttpProxy, opts.AliveSocksProxy = start(t)
				opts.VerifyTLS = verify
				client, err := Get(opts, &Configuration{}, "")
				require.NoError(t, err)
				resp, err := client.Get(server.URL)
				if !verify {
					require.NoError(t, err, "without -verify-tls the proxied request is read")
					_ = resp.Body.Close()
					continue
				}
				require.Error(t, err, "with -verify-tls the proxied request to an untrusted certificate is refused")
				require.Contains(t, err.Error(), "certificate")
			}
		})
	}
}

// startConnectProxy serves HTTP CONNECT on a local port and tunnels each
// connection to the address it names.
func startConnectProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				dst, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				pipeConns(dst, conn)
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

// TestDialVerifiedTLSUsesRequestSNI checks that a request's @tls-sni names the
// certificate to verify: the httptest certificate is for example.com, dialed
// here by its ip.
func TestDialVerifiedTLSUsesRequestSNI(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	base := &tls.Config{RootCAs: roots}
	addr := server.Listener.Addr().String()
	dial := (&net.Dialer{}).DialContext

	ctx := context.WithValue(context.Background(), fastdialer.SniName, "example.com")
	conn, err := dialVerifiedTLS(ctx, dial, "tcp", addr, base, time.Second)
	require.NoError(t, err, "the @tls-sni name is on the certificate")
	_ = conn.Close()

	ctx = context.WithValue(context.Background(), fastdialer.SniName, "other.test")
	_, err = dialVerifiedTLS(ctx, dial, "tcp", addr, base, time.Second)
	require.Error(t, err, "a @tls-sni name that is not on the certificate is refused")
}

// TestDialVerifiedTLSHandshakeTimeout checks that a peer which accepts the
// connection and never answers the handshake fails at the handshake timeout,
// not at the caller's deadline.
func TestDialVerifiedTLSHandshakeTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	_, err = dialVerifiedTLS(ctx, (&net.Dialer{}).DialContext, "tcp", ln.Addr().String(), &tls.Config{}, 200*time.Millisecond)
	require.Error(t, err)
	require.Less(t, time.Since(started), 3*time.Second, "the stalled handshake ends at its timeout, not the caller's deadline")
}

// TestDialVerifiedProxyTLSUsesTheProxyName checks that the handshake with an
// https proxy is verified against the proxy's own name, not the target's -sni
// or @tls-sni: the httptest certificate covers 127.0.0.1, the names do not.
func TestDialVerifiedProxyTLSUsesTheProxyName(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	base := &tls.Config{RootCAs: roots, ServerName: "target.test"}
	addr := server.Listener.Addr().String()
	dial := (&net.Dialer{}).DialContext
	ctx := context.WithValue(context.Background(), fastdialer.SniName, "other.test")

	_, err := dialVerifiedTLS(ctx, dial, "tcp", addr, base, time.Second)
	require.Error(t, err, "the target's names are not on the proxy's certificate")

	conn, err := dialVerifiedProxyTLS(ctx, dial, "tcp", addr, roots, time.Second)
	require.NoError(t, err, "the proxy is verified against its own name")
	_ = conn.Close()
}

func TestHTTPSProxyAddr(t *testing.T) {
	require.Equal(t, "proxy.test:443", httpsProxyAddr("https://proxy.test"))
	require.Equal(t, "proxy.test:8443", httpsProxyAddr("https://user:pass@proxy.test:8443"))
	require.Empty(t, httpsProxyAddr("http://proxy.test:8080"))
	require.Empty(t, httpsProxyAddr("socks5://proxy.test:1080"))
	require.Empty(t, httpsProxyAddr(""))
}

// TestDialVerifiedProxyTLSUsesTheSystemRoots checks that the proxy handshake
// does not take the target's -client-ca pool: with no roots given, the
// httptest certificate, which no system root signs, is refused.
func TestDialVerifiedProxyTLSUsesTheSystemRoots(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	_, err := dialVerifiedProxyTLS(context.Background(), (&net.Dialer{}).DialContext, "tcp", server.Listener.Addr().String(), nil, time.Second)
	require.Error(t, err)
	require.Contains(t, err.Error(), "could not verify tls certificate")
}
