package httpclientpool

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/tlsverify"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

func startLocalHTTPProxy(t *testing.T, routes map[string]string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var forwarded atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		if r.Method == http.MethodConnect {
			targetAddr := r.Host
			if host, _, err := net.SplitHostPort(r.Host); err == nil {
				if mapped, ok := routes[strings.ToLower(host)]; ok {
					targetAddr = mapped
				}
			}
			dst, err := net.Dial("tcp", targetAddr)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = dst.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = dst.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() { defer func() { _ = dst.Close(); _ = clientConn.Close() }(); _, _ = io.Copy(dst, clientConn) }()
			go func() { defer func() { _ = dst.Close(); _ = clientConn.Close() }(); _, _ = io.Copy(clientConn, dst) }()
			return
		}
		reqHost := strings.ToLower(r.URL.Hostname())
		if reqHost == "proxy-only.invalid" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("PROXY-SIDE-DNS-OK:" + reqHost))
			return
		}
		targetURL := *r.URL
		if mapped, ok := routes[reqHost]; ok {
			targetURL.Host = mapped
		}
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		resp, err := (&http.Transport{}).RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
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
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0})

				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				var host string
				switch req[3] {
				case 1, 4:
					n := 4
					if req[3] == 4 {
						n = 16
					}
					ip := make([]byte, n)
					if _, err := io.ReadFull(conn, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				case 3:
					l := make([]byte, 1)
					if _, err := io.ReadFull(conn, l); err != nil {
						return
					}
					dom := make([]byte, l[0])
					if _, err := io.ReadFull(conn, dom); err != nil {
						return
					}
					host = string(dom)
				default:
					return
				}
				portBuf := make([]byte, 2)
				if _, err := io.ReadFull(conn, portBuf); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf)
				forwarded.Add(1)

				dialAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
				if mapped, ok := routes[strings.ToLower(host)]; ok {
					dialAddr = mapped
				}
				dst, err := net.Dial("tcp", dialAddr)
				if err != nil {
					_, _ = conn.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer func() { _ = dst.Close() }()
				_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(dst, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, dst); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return "socks5://" + ln.Addr().String(), &forwarded
}

func startLocalTestDNS(t *testing.T, records map[string][]string) (string, func(name string) int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	queries := make(map[string]int)
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				qname := strings.ToLower(q.Name)
				mu.Lock()
				queries[qname]++
				mu.Unlock()
				ips, ok := records[qname]
				if !ok {
					m.SetRcode(r, dns.RcodeNameError)
				} else if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
					wantV6 := q.Qtype == dns.TypeAAAA
					for _, ip := range ips {
						if strings.Contains(ip, ":") != wantV6 {
							continue
						}
						rrType := "A"
						if wantV6 {
							rrType = "AAAA"
						}
						if rr, rrErr := dns.NewRR(q.Name + " 60 IN " + rrType + " " + ip); rrErr == nil {
							m.Answer = append(m.Answer, rr)
						}
					}
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })

	return pc.LocalAddr().String(), func(name string) int {
		mu.Lock()
		defer mu.Unlock()
		return queries[strings.ToLower(dns.Fqdn(name))]
	}
}

func startLoopbackServer(t *testing.T, useTLS bool, body string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	return startLoopbackHandler(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
}

func startLoopbackHandler(t *testing.T, useTLS bool, handler http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	if useTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv
}

func newPolicyTestClient(t *testing.T, execID string, opts *types.Options, redirects RedirectFlow) *retryablehttp.Client {
	t.Helper()
	opts.SetExecutionID(execID)
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
	client, err := Get(opts, &Configuration{
		Threads:       1,
		MaxRedirects:  5,
		RedirectFlow:  redirects,
		DisableCookie: true,
	}, "test-host-"+execID)
	require.NoError(t, err)
	return client
}

func doExpectPolicyDenied(t *testing.T, client *retryablehttp.Client, rawURL, wantSubstr string) {
	t.Helper()
	req, err := retryablehttp.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err, "expected %s to be denied", rawURL)
	require.True(t, errkit.IsKind(err, errkit.ErrKindNetworkPermanent), "policy denial must be permanent: %v", err)
	if wantSubstr != "" {
		require.ErrorContains(t, err, wantSubstr)
	}
}

func doExpectBody(t *testing.T, client *retryablehttp.Client, rawURL string) string {
	t.Helper()
	req, err := retryablehttp.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err, "expected %s to succeed", rawURL)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	return string(body)
}

func TestProxyNetworkPolicy_HTTPProxyBlocksExcludedDirectRedirectAndAllowsPermitted(t *testing.T) {
	var excludedHits, allowedHits atomic.Int32
	excludedSrv := startLoopbackServer(t, false, "EXCLUDED-SECRET", &excludedHits)
	allowedSrv := startLoopbackServer(t, false, "ALLOWED-OK", &allowedHits)
	redirSrv := startLoopbackHandler(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.2/secret", http.StatusFound)
	}))
	proxySrv, _ := startLocalHTTPProxy(t, map[string]string{"127.0.0.2": excludedSrv.Listener.Addr().String()})

	opts := types.DefaultOptions()
	opts.Timeout, opts.Retries = 3, 0
	opts.AliveHttpProxy = proxySrv.URL
	opts.ExcludeTargets = []string{"127.0.0.2"}
	client := newPolicyTestClient(t, t.Name(), opts, FollowAllRedirect)

	require.Equal(t, "ALLOWED-OK", doExpectBody(t, client, allowedSrv.URL+"/ok"))
	require.Equal(t, int32(1), allowedHits.Load())

	doExpectPolicyDenied(t, client, redirSrv.URL+"/start", protocolstate.ErrHostDenied.Msgf("127.0.0.2").Error())
	doExpectPolicyDenied(t, client, "http://127.0.0.2/direct", protocolstate.ErrHostDenied.Msgf("127.0.0.2").Error())
	require.Zero(t, excludedHits.Load(), "excluded target must not be contacted via HTTP proxy")
}

func TestProxyNetworkPolicy_HTTPProxyBlocksHTTPSConnectEndToEnd(t *testing.T) {
	var excludedHits, allowedHits atomic.Int32
	excludedTLS := startLoopbackServer(t, true, "EXCLUDED-TLS", &excludedHits)
	allowedTLS := startLoopbackServer(t, true, "ALLOWED-TLS", &allowedHits)
	proxySrv, forwarded := startLocalHTTPProxy(t, map[string]string{"127.0.0.2": excludedTLS.Listener.Addr().String()})

	ehOpts := types.DefaultOptions()
	ehOpts.Timeout, ehOpts.Retries = 3, 0
	ehOpts.AliveHttpProxy = proxySrv.URL
	ehOpts.ExcludeTargets = []string{"127.0.0.2"}
	ehClient := newPolicyTestClient(t, t.Name()+"-eh", ehOpts, DontFollowRedirect)

	doExpectPolicyDenied(t, ehClient, "https://127.0.0.2/secret", protocolstate.ErrHostDenied.Msgf("127.0.0.2").Error())
	require.Zero(t, forwarded.Load(), "CONNECT must not be sent for excluded host")
	require.Zero(t, excludedHits.Load())

	require.Equal(t, "ALLOWED-TLS", doExpectBody(t, ehClient, allowedTLS.URL+"/ok"))
	require.Equal(t, int32(1), allowedHits.Load())

	lnaProxy, lnaForwarded := startLocalHTTPProxy(t, nil)
	lnaOpts := types.DefaultOptions()
	lnaOpts.Timeout, lnaOpts.Retries = 3, 0
	lnaOpts.AliveHttpProxy = lnaProxy.URL
	lnaOpts.RestrictLocalNetworkAccess = true
	lnaClient := newPolicyTestClient(t, t.Name()+"-lna", lnaOpts, DontFollowRedirect)

	doExpectPolicyDenied(t, lnaClient, allowedTLS.URL+"/lna", protocolstate.ErrHostDenied.Msgf("127.0.0.1").Error())
	doExpectPolicyDenied(t, lnaClient, "https://[::1]:443/lna", protocolstate.ErrHostDenied.Msgf("::1").Error())
	require.Zero(t, lnaForwarded.Load(), "HTTP proxy must not receive CONNECT for -lna blocked hosts")
}

func TestProxyNetworkPolicy_HTTPProxyValidatesEffectiveHostOverride(t *testing.T) {
	var excludedHits, allowedHits, allowedTLSHits atomic.Int32
	excludedSrv := startLoopbackServer(t, false, "EXCLUDED-SECRET", &excludedHits)
	allowedSrv := startLoopbackServer(t, false, "ALLOWED-OK", &allowedHits)
	allowedTLS := startLoopbackServer(t, true, "ALLOWED-TLS", &allowedTLSHits)
	proxySrv, forwarded := startLocalHTTPProxy(t, map[string]string{
		"127.0.0.2": excludedSrv.Listener.Addr().String(),
	})

	opts := types.DefaultOptions()
	opts.Timeout, opts.Retries = 3, 0
	opts.AliveHttpProxy = proxySrv.URL
	opts.ExcludeTargets = []string{"127.0.0.2"}
	client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

	for _, hostHeader := range []string{"127.0.0.2", "127.0.0.2:8080"} {
		req, err := retryablehttp.NewRequestWithContext(t.Context(), http.MethodGet, allowedSrv.URL+"/ok", nil)
		require.NoError(t, err)
		req.Host = hostHeader
		resp, err := client.Do(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		require.Error(t, err, "expected plain HTTP req.Host=%q to be denied", hostHeader)
		require.True(t, errkit.IsKind(err, errkit.ErrKindNetworkPermanent), "policy denial must be permanent: %v", err)
		require.ErrorContains(t, err, protocolstate.ErrHostDenied.Msgf("127.0.0.2").Error())
	}
	require.Zero(t, excludedHits.Load(), "excluded req.Host target must not be contacted via HTTP proxy")
	require.Zero(t, forwarded.Load(), "denied req.Host override must not reach HTTP proxy")

	// HTTPS CONNECT targets req.URL.Host rather than req.Host.
	tlsReq, err := retryablehttp.NewRequestWithContext(t.Context(), http.MethodGet, allowedTLS.URL+"/ok", nil)
	require.NoError(t, err)
	tlsReq.Host = "127.0.0.2"
	tlsResp, err := client.Do(tlsReq)
	require.NoError(t, err, "HTTPS CONNECT should validate req.URL.Host, not req.Host")
	body, err := io.ReadAll(tlsResp.Body)
	_ = tlsResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, "ALLOWED-TLS", string(body))
	require.Equal(t, int32(1), allowedTLSHits.Load())
}

func TestProxyNetworkPolicy_HTTPProxyAllowsRemoteDNSWithoutPolicy(t *testing.T) {
	proxySrv, forwarded := startLocalHTTPProxy(t, nil)
	opts := types.DefaultOptions()
	opts.Timeout, opts.Retries = 3, 0
	opts.AliveHttpProxy = proxySrv.URL
	client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

	require.Equal(t, "PROXY-SIDE-DNS-OK:proxy-only.invalid", doExpectBody(t, client, "http://proxy-only.invalid/ok"))
	require.Equal(t, int32(1), forwarded.Load())
}

func TestProxyNetworkPolicy_SOCKS5ProxyUsesFastdialerPolicy(t *testing.T) {
	var localHits, excludedTLSHits, allowedDNSHits atomic.Int32
	localSrv := startLoopbackServer(t, false, "LOCAL-OK", &localHits)
	excludedTLS := startLoopbackServer(t, true, "EXCLUDED-TLS", &excludedTLSHits)
	allowedDNSSrv := startLoopbackServer(t, false, "SOCKS5-ALLOWED-OK", &allowedDNSHits)
	redirSrv := startLoopbackHandler(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.2/secret", http.StatusFound)
	}))
	socksURL, forwarded := startLocalSOCKS5Proxy(t, map[string]string{
		"127.0.0.2":      excludedTLS.Listener.Addr().String(),
		"93.184.216.34":  allowedDNSSrv.Listener.Addr().String(),
	})

	// -lna blocks IPv4 and IPv6 loopback via Fastdialer before dialing SOCKS5.
	lnaOpts := types.DefaultOptions()
	lnaOpts.Timeout, lnaOpts.Retries = 3, 0
	lnaOpts.AliveSocksProxy = socksURL
	lnaOpts.RestrictLocalNetworkAccess = true
	lnaClient := newPolicyTestClient(t, t.Name()+"-lna", lnaOpts, FollowAllRedirect)

	doExpectPolicyDenied(t, lnaClient, localSrv.URL+"/lna", fastdialer.NoAddressAllowedError.Error())
	doExpectPolicyDenied(t, lnaClient, "http://[::1]:80/lna", fastdialer.NoAddressAllowedError.Error())
	require.Zero(t, localHits.Load())
	require.Zero(t, forwarded.Load())

	// CIDR exclusion (-eh 127.0.0.0/8) blocks 127.0.0.1 before dialing SOCKS5.
	cidrOpts := types.DefaultOptions()
	cidrOpts.Timeout, cidrOpts.Retries = 3, 0
	cidrOpts.AliveSocksProxy = socksURL
	cidrOpts.ExcludeTargets = []string{"127.0.0.0/8"}
	cidrClient := newPolicyTestClient(t, t.Name()+"-cidr", cidrOpts, DontFollowRedirect)

	doExpectPolicyDenied(t, cidrClient, localSrv.URL+"/cidr", fastdialer.NoAddressAllowedError.Error())
	require.Zero(t, forwarded.Load())

	// -eh 127.0.0.2 allows 127.0.0.1 through SOCKS5 and blocks HTTPS redirect to 127.0.0.2.
	ehOpts := types.DefaultOptions()
	ehOpts.Timeout, ehOpts.Retries = 3, 0
	ehOpts.AliveSocksProxy = socksURL
	ehOpts.ExcludeTargets = []string{"127.0.0.2"}
	ehClient := newPolicyTestClient(t, t.Name()+"-eh", ehOpts, FollowAllRedirect)

	require.Equal(t, "LOCAL-OK", doExpectBody(t, ehClient, localSrv.URL+"/ok"))
	doExpectPolicyDenied(t, ehClient, redirSrv.URL+"/start", fastdialer.NoAddressAllowedError.Error())
	require.Zero(t, excludedTLSHits.Load())

	// Custom -r resolver + -lna + hostname -eh are all enforced by Fastdialer over SOCKS5.
	dnsAddr, dnsQueries := startLocalTestDNS(t, map[string][]string{
		"allowed.test.":      {"93.184.216.34"},
		"sub.excluded.test.": {"93.184.216.34"},
		"internal.test.":     {"127.0.0.1"},
	})
	beforeForwards := forwarded.Load()
	dnsOpts := types.DefaultOptions()
	dnsOpts.Timeout, dnsOpts.Retries = 3, 0
	dnsOpts.AliveSocksProxy = socksURL
	dnsOpts.RestrictLocalNetworkAccess = true
	dnsOpts.ExcludeTargets = []string{"excluded.test"}
	dnsOpts.InternalResolversList = []string{dnsAddr}
	dnsClient := newPolicyTestClient(t, t.Name()+"-dns", dnsOpts, DontFollowRedirect)

	require.Equal(t, "SOCKS5-ALLOWED-OK", doExpectBody(t, dnsClient, "http://allowed.test/ok"))
	require.Equal(t, int32(1), allowedDNSHits.Load())
	require.Equal(t, beforeForwards+1, forwarded.Load())

	beforeSub := dnsQueries("sub.excluded.test")
	doExpectPolicyDenied(t, dnsClient, "http://sub.excluded.test/secret", fastdialer.NoAddressAllowedError.Error())
	require.Equal(t, beforeSub, dnsQueries("sub.excluded.test"), "excluded subdomain must be denied before DNS lookup")
	doExpectPolicyDenied(t, dnsClient, "http://internal.test/secret", fastdialer.NoAddressAllowedError.Error())
	require.Equal(t, beforeForwards+1, forwarded.Load(), "denied hostnames must not be dialed via SOCKS5")
}

func TestProxyNetworkPolicy_DeniedRequestIsNotRetried(t *testing.T) {
	httpProxy, httpForwarded := startLocalHTTPProxy(t, nil)
	socksURL, socksForwarded := startLocalSOCKS5Proxy(t, nil)

	for _, tc := range []struct {
		name      string
		configure func(*types.Options)
		forwarded *atomic.Int32
	}{
		{"HTTP proxy", func(o *types.Options) { o.AliveHttpProxy = httpProxy.URL }, httpForwarded},
		{"SOCKS5 proxy", func(o *types.Options) { o.AliveSocksProxy = socksURL }, socksForwarded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := types.DefaultOptions()
			opts.Timeout, opts.Retries = 3, 2
			opts.ExcludeTargets = []string{"127.0.0.2"}
			tc.configure(opts)

			client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)
			var attempts atomic.Int32
			client.RequestLogHook = func(_ *http.Request, _ int) { attempts.Add(1) }

			doExpectPolicyDenied(t, client, "http://127.0.0.2/denied", "")
			require.Equal(t, int32(1), attempts.Load(), "policy-denied proxied request must not be retried")
			require.Zero(t, tc.forwarded.Load())
		})
	}
}

func TestProxyNetworkPolicy_TLSVerifyPreservesProxyPolicy(t *testing.T) {
	proxySrv, _ := startLocalHTTPProxy(t, nil)
	opts := types.DefaultOptions()
	opts.Timeout, opts.Retries = 3, 0
	opts.AliveHttpProxy = proxySrv.URL
	opts.ExcludeTargets = []string{"127.0.0.2"}

	client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)
	verifying := tlsverify.Client(client.HTTPClient)
	tr, ok := verifying.Transport.(*http.Transport)
	require.True(t, ok, "tlsverify must still unwrap to *http.Transport")
	require.False(t, tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify)
	require.NotNil(t, tr.Proxy)

	u, err := url.Parse("https://127.0.0.2:443/")
	require.NoError(t, err)
	_, err = tr.Proxy(&http.Request{URL: u, TLS: &tls.ConnectionState{}})
	require.Error(t, err)
	require.ErrorContains(t, err, protocolstate.ErrHostDenied.Msgf("127.0.0.2").Error())
}
