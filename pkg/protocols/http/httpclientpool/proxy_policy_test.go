package httpclientpool

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/tlsverify"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

func pipeConns(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_, _ = a.Close(), b.Close()
}

func startLocalHTTPProxy(t *testing.T, routes map[string]string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var forwarded atomic.Int32
	outbound := &http.Transport{}
	t.Cleanup(outbound.CloseIdleConnections)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		if r.Method == http.MethodConnect {
			addr := r.Host
			if h, _, err := net.SplitHostPort(r.Host); err == nil && routes[strings.ToLower(h)] != "" {
				addr = routes[strings.ToLower(h)]
			}
			dst, err := net.Dial("tcp", addr)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			if hj, ok := w.(http.Hijacker); ok {
				if cc, _, err := hj.Hijack(); err == nil {
					_, _ = cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					go pipeConns(dst, cc)
					return
				}
			}
			_ = dst.Close()
			return
		}
		u := *r.URL
		reqHost := strings.ToLower(u.Hostname())
		if reqHost == "proxy-only.invalid" {
			_, _ = w.Write([]byte("PROXY-SIDE-DNS-OK:" + reqHost))
			return
		}
		if mapped := routes[reqHost]; mapped != "" {
			u.Host = mapped
		}
		outReq := r.Clone(r.Context())
		outReq.URL, outReq.Host, outReq.RequestURI, outReq.Body = &u, u.Host, "", nil
		resp, err := outbound.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		maps.Copy(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv, &forwarded
}

func startLocalSOCKS5Proxy(t *testing.T, routes map[string]string) (string, *atomic.Int32) {
	t.Helper()
	var forwarded atomic.Int32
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
				var b [260]byte
				read := func(n int) bool { _, err := io.ReadFull(conn, b[:n]); return err == nil }
				if !read(2) || b[0] != 5 || !read(int(b[1])) {
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				if !read(4) || b[0] != 5 || b[1] != 1 {
					return
				}
				atyp := b[3]
				var (
					host string
					port uint16
				)
				switch atyp {
				case 1:
					if !read(6) {
						return
					}
					host = net.IP(b[:4]).String()
					port = binary.BigEndian.Uint16(b[4:6])
				case 4:
					if !read(18) {
						return
					}
					host = net.IP(b[:16]).String()
					port = binary.BigEndian.Uint16(b[16:18])
				case 3:
					if !read(1) {
						return
					}
					n := int(b[0])
					if n == 0 || !read(n+2) {
						return
					}
					host = string(b[:n])
					port = binary.BigEndian.Uint16(b[n : n+2])
				default:
					return
				}
				forwarded.Add(1)
				addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
				if mapped := routes[strings.ToLower(host)]; mapped != "" {
					addr = mapped
				}
				dst, err := net.Dial("tcp", addr)
				if err != nil {
					_, _ = conn.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				pipeConns(dst, conn)
			}()
		}
	}()
	return "socks5://" + ln.Addr().String(), &forwarded
}

func startLocalTestDNS(t *testing.T, records map[string]string) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var queries atomic.Int32
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg).SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				queries.Add(1)
				if ip, ok := records[strings.ToLower(q.Name)]; !ok {
					m.SetRcode(r, dns.RcodeNameError)
				} else if q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), &queries
}

type proxyTestCfg struct {
	httpProxy, socksProxy string
	lna                   bool
	exclude, resolvers    []string
	retries               int
	redirects             RedirectFlow
}

func startLoopbackServer(t *testing.T, useTLS bool, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); _, _ = w.Write([]byte(body)) }))
	if useTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv, &hits
}

func newPolicyTestClient(t *testing.T, execID string, cfg proxyTestCfg) *retryablehttp.Client {
	t.Helper()
	opts := types.DefaultOptions()
	opts.Timeout, opts.Retries = 3, cfg.retries
	opts.AliveHttpProxy, opts.AliveSocksProxy, opts.RestrictLocalNetworkAccess = cfg.httpProxy, cfg.socksProxy, cfg.lna
	opts.ExcludeTargets, opts.InternalResolversList = cfg.exclude, cfg.resolvers
	opts.SetExecutionID(execID)
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
	if len(cfg.resolvers) > 0 {
		// Isolate test DNS from the host's /etc/resolv.conf and /etc/hosts so
		// wildcard local resolvers or search domains cannot answer .test names.
		state := protocolstate.GetDialersWithId(opts.ExecutionId)
		require.NotNil(t, state)
		dialerOpts := fastdialer.DefaultOptions
		dialerOpts.HostsFile = false
		dialerOpts.ResolversFile = false
		dialerOpts.BaseResolvers = cfg.resolvers
		dialerOpts.DialerTimeout = 3 * time.Second
		dialerOpts.NetworkPolicy = state.NetworkPolicy
		if cfg.socksProxy != "" {
			socksURL, err := url.Parse(cfg.socksProxy)
			require.NoError(t, err)
			socksDialer, err := proxy.FromURL(socksURL, &net.Dialer{Timeout: 3 * time.Second})
			require.NoError(t, err)
			dialerOpts.ProxyDialer = &socksDialer
		}
		isolatedDialer, err := fastdialer.NewDialer(dialerOpts)
		require.NoError(t, err)
		oldDialer := state.Fastdialer
		state.Fastdialer = isolatedDialer
		if oldDialer != nil {
			oldDialer.Close()
		}
	}
	client, err := Get(opts, &Configuration{Threads: 1, MaxRedirects: 5, RedirectFlow: cfg.redirects, DisableCookie: true}, "test-host-"+execID)
	require.NoError(t, err)
	return client
}

func doPolicyReq(ctx context.Context, client *retryablehttp.Client, rawURL, hostHeader string) (string, error) {
	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Host = hostHeader
	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err == nil {
			return string(body), readErr
		}
	}
	return "", err
}

func expectPolicyDenied(t *testing.T, client *retryablehttp.Client, rawURL, hostHeader, wantSubstr string) {
	t.Helper()
	_, err := doPolicyReq(t.Context(), client, rawURL, hostHeader)
	require.Error(t, err, "expected %s (Host=%q) to be denied", rawURL, hostHeader)
	require.True(t, errkit.IsKind(err, errkit.ErrKindNetworkPermanent), "policy denial must be permanent: %v", err)
	require.ErrorContains(t, err, wantSubstr)
}

func expectBody(t *testing.T, client *retryablehttp.Client, rawURL, hostHeader string) string {
	t.Helper()
	body, err := doPolicyReq(t.Context(), client, rawURL, hostHeader)
	require.NoError(t, err, "expected %s to succeed", rawURL)
	return body
}

func TestProxyNetworkPolicy(t *testing.T) {
	excludedSrv, excludedHits := startLoopbackServer(t, false, "EXCLUDED-SECRET")
	allowedSrv, allowedHits := startLoopbackServer(t, false, "ALLOWED-OK")
	excludedTLS, excludedTLSHits := startLoopbackServer(t, true, "EXCLUDED-TLS")
	allowedTLS, allowedTLSHits := startLoopbackServer(t, true, "ALLOWED-TLS")
	allowedPort, allowedTLSPort := strconv.Itoa(allowedSrv.Listener.Addr().(*net.TCPAddr).Port), strconv.Itoa(allowedTLS.Listener.Addr().(*net.TCPAddr).Port)
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targets := map[string]string{"/http": "http://127.0.0.2/secret", "/https": "https://127.0.0.2/secret", "/empty": "http://:" + allowedPort + "/secret"}
		http.Redirect(w, r, targets[r.URL.Path], http.StatusFound)
	}))
	t.Cleanup(redirSrv.Close)

	eh127002 := []string{"127.0.0.2"}
	wantHTTPDenied := protocolstate.ErrHostDenied.Msgf("127.0.0.2").Error()
	wantSOCKSDenied := fastdialer.NoAddressAllowedError.Error()

	httpProxy, httpFwd := startLocalHTTPProxy(t, map[string]string{"127.0.0.2": excludedSrv.Listener.Addr().String()})
	tlsProxy, tlsFwd := startLocalHTTPProxy(t, map[string]string{"127.0.0.2": excludedTLS.Listener.Addr().String()})
	plainProxy, plainFwd := startLocalHTTPProxy(t, nil)
	socksURL, socksFwd := startLocalSOCKS5Proxy(t, map[string]string{
		"127.0.0.2":           excludedTLS.Listener.Addr().String(),
		"93.184.216.34":       allowedSrv.Listener.Addr().String(),
		"93.184.216.35":       allowedTLS.Listener.Addr().String(),
		"proxy-only.test":     allowedSrv.Listener.Addr().String(),
		"proxy-only-tls.test": allowedTLS.Listener.Addr().String(),
	})

	t.Run("HTTP proxy direct redirect CONNECT and remote DNS", func(t *testing.T) {
		client := newPolicyTestClient(t, t.Name(), proxyTestCfg{httpProxy: httpProxy.URL, exclude: eh127002, redirects: FollowAllRedirect})
		require.Equal(t, "ALLOWED-OK", expectBody(t, client, allowedSrv.URL+"/ok", ""))
		require.Equal(t, int32(1), allowedHits.Load())
		expectPolicyDenied(t, client, redirSrv.URL+"/http", "", wantHTTPDenied)
		expectPolicyDenied(t, client, "http://127.0.0.2/direct", "", wantHTTPDenied)
		require.Zero(t, excludedHits.Load())

		tlsClient := newPolicyTestClient(t, t.Name()+"-tls", proxyTestCfg{httpProxy: tlsProxy.URL, exclude: eh127002})
		expectPolicyDenied(t, tlsClient, "https://127.0.0.2/secret", "", wantHTTPDenied)
		require.Zero(t, tlsFwd.Load())
		require.Zero(t, excludedTLSHits.Load())
		require.Equal(t, "ALLOWED-TLS", expectBody(t, tlsClient, allowedTLS.URL+"/ok", ""))
		require.Equal(t, int32(1), allowedTLSHits.Load())

		lnaClient := newPolicyTestClient(t, t.Name()+"-lna", proxyTestCfg{httpProxy: plainProxy.URL, lna: true})
		expectPolicyDenied(t, lnaClient, allowedTLS.URL+"/lna", "", protocolstate.ErrHostDenied.Msgf("127.0.0.1").Error())
		expectPolicyDenied(t, lnaClient, "https://[::1]:443/lna", "", protocolstate.ErrHostDenied.Msgf("::1").Error())
		require.Zero(t, plainFwd.Load())

		openClient := newPolicyTestClient(t, t.Name()+"-open", proxyTestCfg{httpProxy: plainProxy.URL})
		require.Equal(t, "PROXY-SIDE-DNS-OK:proxy-only.invalid", expectBody(t, openClient, "http://proxy-only.invalid/ok", ""))
		require.Equal(t, int32(1), plainFwd.Load())
	})

	t.Run("HTTP proxy Host override empty-host and percent authority", func(t *testing.T) {
		client := newPolicyTestClient(t, t.Name(), proxyTestCfg{httpProxy: httpProxy.URL, exclude: eh127002, redirects: FollowAllRedirect})
		beforeHTTP, beforeTLS, beforeFwd := allowedHits.Load(), allowedTLSHits.Load(), httpFwd.Load()
		expectPolicyDenied(t, client, allowedSrv.URL+"/ok", "127.0.0.2", wantHTTPDenied)
		expectPolicyDenied(t, client, allowedSrv.URL+"/ok", "127.0.0.2:8080", wantHTTPDenied)
		expectPolicyDenied(t, client, "http://127.0.0.2/secret", allowedSrv.Listener.Addr().String(), wantHTTPDenied)
		expectPolicyDenied(t, client, allowedSrv.URL+"/ok", "127.0.0.1%2f127.0.0.2", "dropped by network policy")
		require.Zero(t, excludedHits.Load())
		require.Equal(t, beforeHTTP, allowedHits.Load())
		require.Equal(t, beforeFwd, httpFwd.Load())
		// A Location with a port and no host name is not a hop that can be
		// requested at all: it is reported as the 3xx it is rather than sent, so
		// the request itself is the only one that reaches the proxy and the
		// excluded host is never asked for anything. The policy still denies the
		// same shape when it is requested directly, which the two cases below pin.
		beforeEmptyFwd := httpFwd.Load()
		require.Contains(t, expectBody(t, client, redirSrv.URL+"/empty", ""), "Found", "the redirect is reported")
		require.Equal(t, beforeEmptyFwd+1, httpFwd.Load(), "only the request itself reached the proxy; the hop with no host name was not sent")
		require.Equal(t, beforeHTTP, allowedHits.Load())
		// HTTPS CONNECT targets req.URL.Host rather than req.Host.
		require.Equal(t, "ALLOWED-TLS", expectBody(t, client, allowedTLS.URL+"/ok", "127.0.0.2"))
		require.Equal(t, beforeTLS+1, allowedTLSHits.Load())

		beforePlain := plainFwd.Load()
		lnaClient := newPolicyTestClient(t, t.Name()+"-lna", proxyTestCfg{httpProxy: plainProxy.URL, lna: true})
		expectPolicyDenied(t, lnaClient, "http://:"+allowedPort+"/secret", "", "dropped by network policy")
		expectPolicyDenied(t, lnaClient, "https://:"+allowedTLSPort+"/secret", "", "dropped by network policy")
		require.Equal(t, beforePlain, plainFwd.Load())
		for in, want := range map[string]string{
			"::1": "::1", "fe80::1": "fe80::1", "fe80::1%eth0": "fe80::1",
			"[::1]": "::1", "[::1%25lo]:8080": "::1", "[fe80::1%eth0]:443": "fe80::1",
			"[fe80::1%en~0]:443": "fe80::1", "[::ffff:127.0.0.1%25lo]:8080": "::ffff:127.0.0.1",
			"example.com:": "example.com", "example.com:8080": "example.com", "EXAMPLE.COM:8080": "example.com",
			"bücher.test": "xn--bcher-kva.test", "例え.test:443": "xn--r8jz45g.test",
		} {
			got, ok := parsePolicyHost(in)
			require.True(t, ok, in)
			require.Equal(t, want, got, in)
		}

		// Invalid hosts must be rejected BEFORE protocolstate.IsHostAllowed (so
		// behavior does not depend on OS DNS resolvers such as macOS turning
		// "127.0.0.1%2f127.0.0.2" into 127.0.0.1). Using an unregistered execID
		// makes IsHostAllowed return true, proving rejection happens beforehand.
		for _, badHost := range []string{
			"127.0.0.1%2f127.0.0.2",
			"127.0.0.1/127.0.0.2",
			"127.0.0.1:80/127.0.0.2",
			"127.0.0.1:80@127.0.0.2",
			"127.0.0.1:80%2f127.0.0.2",
			"127.0.0.1%2f:foo:8080",
			"127.0.0.1:65536",
			"127.0.0.1:+80",
			"user@127.0.0.2",
			"127.0.0.1\\127.0.0.2",
			"evil host.test",
			"127.1",
			"2130706433",
			"0177.0.0.1",
			"0x7f000001",
			"0x7f.1",
			"127.0x1",
			"0X7F.0.0.1",
			"0x7f000001.",
			"xn--a",
			"XN--a.test",
			".",
			"-bad.test",
			"bad-.test",
			"a..b.test",
			"[::1",
			"[127.0.0.1]:8080",
			"[fe80::1%eth0/evil]:443",
			"127.0.0.1\uff0f127.0.0.2",
			"127\u30020\u30020\u30021",
			strings.Repeat("a", 64) + ".test",
			strings.Repeat("a.", 128) + "test",
		} {
			_, ok := parsePolicyHost(badHost)
			require.False(t, ok, "expected parsePolicyHost(%q) to reject", badHost)
			for _, req := range []*http.Request{
				{URL: &url.URL{Scheme: "http", Host: "127.0.0.1:80"}, Host: badHost},
				{URL: &url.URL{Scheme: "http", Host: badHost}},
			} {
				err := checkHTTPProxyRequestAllowed("unregistered-exec-id", req)
				require.Error(t, err, "expected invalid host %q to be rejected before policy lookup", badHost)
				require.True(t, errkit.IsKind(err, errkit.ErrKindNetworkPermanent), "host %q denial must be permanent: %v", badHost, err)
				require.ErrorContains(t, err, "dropped by network policy", "host %q", badHost)
			}
		}
		for _, goodHost := range []string{
			"127.0.0.1",
			"127.0.0.1:8080",
			"::1",
			"[::1]:443",
			"[fe80::1%eth0]:443",
			"[::ffff:127.0.0.1%25lo]:8080",
			"localhost",
			"example.com",
			"example.com.",
			"sub-1.my_service.internal:8443",
			"bücher.test",
			"例え.test:443",
		} {
			host, ok := parsePolicyHost(goodHost)
			require.True(t, ok, "expected parsePolicyHost(%q) to accept", goodHost)
			require.NotEmpty(t, host, "expected parsePolicyHost(%q) to return non-empty host", goodHost)
		}
	})

	t.Run("missing execution state fails closed", func(t *testing.T) {
		_, err := checkHTTPProxyHostAllowed("unregistered-exec-id", "example.com:443")
		require.Error(t, err)
		require.True(t, errkit.IsKind(err, errkit.ErrKindNetworkPermanent), "missing state denial must be permanent: %v", err)
		require.ErrorContains(t, err, "dropped by network policy")
	})

	t.Run("SOCKS5 proxy uses Fastdialer policy", func(t *testing.T) {
		beforeAllowed, beforeTLS := allowedHits.Load(), allowedTLSHits.Load()
		lnaClient := newPolicyTestClient(t, t.Name()+"-lna", proxyTestCfg{socksProxy: socksURL, lna: true, redirects: FollowAllRedirect})
		expectPolicyDenied(t, lnaClient, allowedSrv.URL+"/lna", "", wantSOCKSDenied)
		expectPolicyDenied(t, lnaClient, "http://[::1]:80/lna", "", wantSOCKSDenied)
		expectPolicyDenied(t, lnaClient, "http://:"+allowedPort+"/secret", "", "dropped by network policy")
		expectPolicyDenied(t, lnaClient, "https://:"+allowedTLSPort+"/secret", "", "dropped by network policy")
		require.Equal(t, beforeAllowed, allowedHits.Load())
		require.Equal(t, beforeTLS, allowedTLSHits.Load())
		require.Zero(t, socksFwd.Load())

		openClient := newPolicyTestClient(t, t.Name()+"-open", proxyTestCfg{socksProxy: socksURL})
		require.Equal(t, "ALLOWED-OK", expectBody(t, openClient, "http://proxy-only.test/ok", ""))
		require.Equal(t, "ALLOWED-TLS", expectBody(t, openClient, "https://proxy-only-tls.test/ok", ""))
		require.Equal(t, beforeAllowed+1, allowedHits.Load())
		require.Equal(t, beforeTLS+1, allowedTLSHits.Load())
		require.Equal(t, int32(2), socksFwd.Load())

		cidrClient := newPolicyTestClient(t, t.Name()+"-cidr", proxyTestCfg{socksProxy: socksURL, exclude: []string{"127.0.0.0/8"}})
		expectPolicyDenied(t, cidrClient, allowedSrv.URL+"/cidr", "", wantSOCKSDenied)
		require.Equal(t, int32(2), socksFwd.Load())

		ehClient := newPolicyTestClient(t, t.Name()+"-eh", proxyTestCfg{socksProxy: socksURL, exclude: eh127002, redirects: FollowAllRedirect})
		require.Equal(t, "ALLOWED-OK", expectBody(t, ehClient, allowedSrv.URL+"/ok", ""))
		expectPolicyDenied(t, ehClient, redirSrv.URL+"/https", "", wantSOCKSDenied)
		require.Zero(t, excludedTLSHits.Load())

		dnsAddr, dnsQueries := startLocalTestDNS(t, map[string]string{
			"allowed.test.": "93.184.216.34", "allowed-tls.test.": "93.184.216.35",
			"sub.excluded.test.": "93.184.216.34", "internal.test.": "127.0.0.1",
		})
		beforeHTTP, beforeTLS, beforeFwd := allowedHits.Load(), allowedTLSHits.Load(), socksFwd.Load()
		dnsClient := newPolicyTestClient(t, t.Name()+"-dns", proxyTestCfg{socksProxy: socksURL, lna: true, exclude: []string{"excluded.test"}, resolvers: []string{dnsAddr}})
		require.Equal(t, "ALLOWED-OK", expectBody(t, dnsClient, "http://allowed.test/ok", ""))
		require.Equal(t, beforeHTTP+1, allowedHits.Load())
		require.Equal(t, "ALLOWED-TLS", expectBody(t, dnsClient, "https://allowed-tls.test/ok", ""))
		require.Equal(t, beforeTLS+1, allowedTLSHits.Load())
		require.Equal(t, beforeFwd+2, socksFwd.Load())
		beforeDNS := dnsQueries.Load()
		expectPolicyDenied(t, dnsClient, "http://sub.excluded.test/secret", "", wantSOCKSDenied)
		require.Equal(t, beforeDNS, dnsQueries.Load())
		expectPolicyDenied(t, dnsClient, "http://internal.test/secret", "", wantSOCKSDenied)
		require.Equal(t, beforeFwd+2, socksFwd.Load())
	})

	t.Run("non-retry tlsverify and concurrency", func(t *testing.T) {
		verifyClient := newPolicyTestClient(t, t.Name()+"-tlsverify", proxyTestCfg{httpProxy: plainProxy.URL, exclude: eh127002})
		tr, ok := tlsverify.Client(verifyClient.HTTPClient).Transport.(*http.Transport)
		require.True(t, ok, "tlsverify must unwrap to *http.Transport")
		require.False(t, tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify)
		require.NotNil(t, tr.Proxy)
		_, err := tr.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "127.0.0.2:443", Path: "/"}, TLS: &tls.ConnectionState{}})
		require.ErrorContains(t, err, wantHTTPDenied)

		for _, mode := range []struct {
			name string
			cfg  proxyTestCfg
			fwd  *atomic.Int32
		}{
			{"HTTP", proxyTestCfg{httpProxy: plainProxy.URL, exclude: eh127002, retries: 2}, plainFwd},
			{"SOCKS5", proxyTestCfg{socksProxy: socksURL, exclude: eh127002, retries: 2}, socksFwd},
		} {
			t.Run(mode.name, func(t *testing.T) {
				client := newPolicyTestClient(t, t.Name(), mode.cfg)
				var attempts atomic.Int32
				client.RequestLogHook = func(_ *http.Request, _ int) { attempts.Add(1) }
				for _, rawURL := range []string{"http://127.0.0.2/denied", "https://127.0.0.2/denied"} {
					attempts.Store(0)
					before := mode.fwd.Load()
					expectPolicyDenied(t, client, rawURL, "", "")
					require.Equal(t, int32(1), attempts.Load())
					require.Equal(t, before, mode.fwd.Load())
				}
				client.RequestLogHook = nil
				var wg sync.WaitGroup
				errCh := make(chan error, 16)
				for range 8 {
					wg.Go(func() {
						if body, err := doPolicyReq(t.Context(), client, allowedSrv.URL+"/ok", ""); err != nil || body != "ALLOWED-OK" {
							errCh <- fmt.Errorf("allowed req failed: body=%q err=%v", body, err)
						}
					})
					wg.Go(func() {
						if _, err := doPolicyReq(t.Context(), client, "http://127.0.0.2/denied", ""); err == nil || !errkit.IsKind(err, errkit.ErrKindNetworkPermanent) {
							errCh <- fmt.Errorf("expected permanent denial, got: %v", err)
						}
					})
				}
				wg.Wait()
				close(errCh)
				for err := range errCh {
					require.NoError(t, err)
				}
			})
		}
	})
}
