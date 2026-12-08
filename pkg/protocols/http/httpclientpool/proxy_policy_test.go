package httpclientpool

import (
	"context"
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
	"github.com/projectdiscovery/networkpolicy"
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
		if reqHost == "proxy-only.invalid" || reqHost == "notexcluded.invalid" || reqHost == "allowed.test" || reqHost == "allowed-v6.test" || reqHost == "bücher.invalid" || reqHost == "xn--bcher-kva.invalid" {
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

func doExpectDenied(t *testing.T, client *retryablehttp.Client, rawURL, deniedHost string) {
	t.Helper()
	req, err := retryablehttp.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err, "expected %s to be denied", rawURL)
	require.True(t, errkit.IsKind(err, errkit.ErrKindNetworkPermanent), "policy denial must be permanent: %v", err)
	if deniedHost != "" {
		require.ErrorContains(t, err, protocolstate.ErrHostDenied.Msgf(deniedHost).Error())
	} else {
		require.ErrorContains(t, err, "dropped by network policy")
	}
}

func doExpectBody(t *testing.T, client *retryablehttp.Client, rawURL string) string {
	t.Helper()
	req, err := retryablehttp.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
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

	doExpectDenied(t, client, redirSrv.URL+"/start", "127.0.0.2")
	doExpectDenied(t, client, "http://127.0.0.2/direct", "127.0.0.2")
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

	doExpectDenied(t, ehClient, "https://127.0.0.2/secret", "127.0.0.2")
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

	doExpectDenied(t, lnaClient, allowedTLS.URL+"/lna", "127.0.0.1")
	doExpectDenied(t, lnaClient, "https://[::1]:443/lna", "::1")
	require.Zero(t, lnaForwarded.Load(), "HTTP proxy must not receive CONNECT for -lna blocked hosts")
}

func TestProxyNetworkPolicy_HTTPProxyHostnameExcludeSubdomainRegexAndRemoteDNS(t *testing.T) {
	proxySrv, forwarded := startLocalHTTPProxy(t, nil)

	opts := types.DefaultOptions()
	opts.Timeout, opts.Retries = 3, 0
	opts.AliveHttpProxy = proxySrv.URL
	opts.ExcludeTargets = []string{"excluded.invalid"}
	client := newPolicyTestClient(t, t.Name()+"-domain", opts, DontFollowRedirect)

	for _, denied := range []string{
		"http://excluded.invalid/direct",
		"http://sub.excluded.invalid/sub",
		"http://EXCLUDED.INVALID./fqdn",
	} {
		doExpectDenied(t, client, denied, "")
	}
	require.Zero(t, forwarded.Load(), "denied hostnames must never reach HTTP proxy")

	require.Equal(t, "PROXY-SIDE-DNS-OK:proxy-only.invalid", doExpectBody(t, client, "http://proxy-only.invalid/ok"))
	require.Equal(t, "PROXY-SIDE-DNS-OK:notexcluded.invalid", doExpectBody(t, client, "http://notexcluded.invalid/ok"))
	require.Equal(t, int32(2), forwarded.Load())

	// Regex -eh must match locally-resolvable hostnames too (e.g. localhost).
	localSrv := startLoopbackServer(t, false, "OK", nil)
	_, port, err := net.SplitHostPort(localSrv.Listener.Addr().String())
	require.NoError(t, err)

	regexProxy, regexForwarded := startLocalHTTPProxy(t, nil)
	regexOpts := types.DefaultOptions()
	regexOpts.Timeout, regexOpts.Retries = 3, 0
	regexOpts.AliveHttpProxy = regexProxy.URL
	regexOpts.ExcludeTargets = []string{"^local.*$"}
	regexClient := newPolicyTestClient(t, t.Name()+"-regex", regexOpts, DontFollowRedirect)

	doExpectDenied(t, regexClient, "http://localhost:"+port+"/secret", "localhost")
	require.Zero(t, regexForwarded.Load(), "regex-excluded hostname must not reach HTTP proxy")
}

func TestProxyNetworkPolicy_HonorsCustomResolverAndMultiRecordIPPolicy(t *testing.T) {
	dnsAddr, dnsQueries := startLocalTestDNS(t, map[string][]string{
		"allowed.test.":      {"93.184.216.34"},
		"sub.excluded.test.": {"93.184.216.34"},
		"dual-cidr.test.":    {"93.184.216.34", "198.51.100.5"},
		"denied-cidr.test.":  {"198.51.100.5"},
		"dual-lna.test.":     {"93.184.216.34", "127.0.0.1"},
		"internal.test.":     {"127.0.0.1"},
	})

	t.Run("HTTP proxy CIDR and hostname policy", func(t *testing.T) {
		proxySrv, forwarded := startLocalHTTPProxy(t, nil)
		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveHttpProxy = proxySrv.URL
		opts.ExcludeTargets = []string{"198.51.100.0/24", "excluded.test"}
		opts.InternalResolversList = []string{dnsAddr}
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

		require.Equal(t, "PROXY-SIDE-DNS-OK:allowed.test", doExpectBody(t, client, "http://allowed.test/ok"))
		require.Equal(t, int32(1), forwarded.Load())

		beforeSub := dnsQueries("sub.excluded.test")
		doExpectDenied(t, client, "http://sub.excluded.test/secret", "sub.excluded.test")
		require.Equal(t, beforeSub, dnsQueries("sub.excluded.test"), "excluded subdomain must be denied before DNS lookup")
		doExpectDenied(t, client, "http://dual-cidr.test/secret", "dual-cidr.test")
		doExpectDenied(t, client, "http://denied-cidr.test/secret", "denied-cidr.test")
		doExpectDenied(t, client, "http://proxy-only.invalid/secret", "proxy-only.invalid")
		require.Equal(t, int32(1), forwarded.Load(), "denied hostnames must not be forwarded to HTTP proxy")
	})

	t.Run("SOCKS5 proxy -lna and hostname policy", func(t *testing.T) {
		var allowedHits atomic.Int32
		allowedSrv := startLoopbackServer(t, false, "SOCKS5-ALLOWED-OK", &allowedHits)
		socksURL, forwarded := startLocalSOCKS5Proxy(t, map[string]string{"allowed.test": allowedSrv.Listener.Addr().String()})

		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveSocksProxy = socksURL
		opts.RestrictLocalNetworkAccess = true
		opts.ExcludeTargets = []string{"excluded.test"}
		opts.InternalResolversList = []string{dnsAddr}
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

		require.Equal(t, "SOCKS5-ALLOWED-OK", doExpectBody(t, client, "http://allowed.test/ok"))
		require.Equal(t, int32(1), allowedHits.Load())
		require.Equal(t, int32(1), forwarded.Load())

		beforeSub := dnsQueries("sub.excluded.test")
		doExpectDenied(t, client, "http://sub.excluded.test/secret", "sub.excluded.test")
		require.Equal(t, beforeSub, dnsQueries("sub.excluded.test"), "excluded subdomain must be denied before DNS lookup")
		doExpectDenied(t, client, "http://dual-lna.test/secret", "dual-lna.test")
		doExpectDenied(t, client, "http://internal.test/secret", "internal.test")
		doExpectDenied(t, client, "http://proxy-only.invalid/secret", "proxy-only.invalid")
		require.Equal(t, int32(1), forwarded.Load(), "denied hostnames must not be dialed via SOCKS5")
	})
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

func TestProxyNetworkPolicy_SOCKS5ProxyBlocksLNAExcludedCIDRIPv6AndDomain(t *testing.T) {
	var localHits, excludedTLSHits, remoteDomainHits atomic.Int32
	localSrv := startLoopbackServer(t, false, "LOCAL-OK", &localHits)
	excludedTLS := startLoopbackServer(t, true, "EXCLUDED-TLS", &excludedTLSHits)
	remoteDomainSrv := startLoopbackServer(t, false, "SOCKS5-REMOTE-DNS-OK", &remoteDomainHits)
	redirSrv := startLoopbackHandler(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.2/secret", http.StatusFound)
	}))
	socksURL, forwarded := startLocalSOCKS5Proxy(t, map[string]string{
		"127.0.0.2":          excludedTLS.Listener.Addr().String(),
		"proxy-only.invalid": remoteDomainSrv.Listener.Addr().String(),
	})

	// 1. -lna blocks IPv4 and IPv6 loopback before dialing SOCKS5.
	lnaOpts := types.DefaultOptions()
	lnaOpts.Timeout, lnaOpts.Retries = 3, 0
	lnaOpts.AliveSocksProxy = socksURL
	lnaOpts.RestrictLocalNetworkAccess = true
	lnaClient := newPolicyTestClient(t, t.Name()+"-lna", lnaOpts, FollowAllRedirect)

	doExpectDenied(t, lnaClient, localSrv.URL+"/lna", "127.0.0.1")
	doExpectDenied(t, lnaClient, "http://[::1]:80/lna", "::1")
	require.Zero(t, localHits.Load())
	require.Zero(t, forwarded.Load())

	// 2. CIDR exclusion (-eh 127.0.0.0/8) blocks 127.0.0.1.
	cidrOpts := types.DefaultOptions()
	cidrOpts.Timeout, cidrOpts.Retries = 3, 0
	cidrOpts.AliveSocksProxy = socksURL
	cidrOpts.ExcludeTargets = []string{"127.0.0.0/8"}
	cidrClient := newPolicyTestClient(t, t.Name()+"-cidr", cidrOpts, DontFollowRedirect)

	doExpectDenied(t, cidrClient, localSrv.URL+"/cidr", "127.0.0.1")
	require.Zero(t, forwarded.Load())

	// 3. -eh 127.0.0.2 allows 127.0.0.1 and blocks HTTPS redirect to 127.0.0.2.
	ehOpts := types.DefaultOptions()
	ehOpts.Timeout, ehOpts.Retries = 3, 0
	ehOpts.AliveSocksProxy = socksURL
	ehOpts.ExcludeTargets = []string{"127.0.0.2"}
	ehClient := newPolicyTestClient(t, t.Name()+"-eh", ehOpts, FollowAllRedirect)

	require.Equal(t, "LOCAL-OK", doExpectBody(t, ehClient, localSrv.URL+"/ok"))
	doExpectDenied(t, ehClient, redirSrv.URL+"/start", "127.0.0.2")
	require.Zero(t, excludedTLSHits.Load())

	// 4. Hostname-only -eh over SOCKS5 ATYP=0x03 blocks excluded subdomain and allows proxy-only domain.
	domOpts := types.DefaultOptions()
	domOpts.Timeout, domOpts.Retries = 3, 0
	domOpts.AliveSocksProxy = socksURL
	domOpts.ExcludeTargets = []string{"excluded.invalid"}
	domClient := newPolicyTestClient(t, t.Name()+"-domain", domOpts, DontFollowRedirect)

	doExpectDenied(t, domClient, "http://sub.excluded.invalid/secret", "sub.excluded.invalid")
	require.Equal(t, "SOCKS5-REMOTE-DNS-OK", doExpectBody(t, domClient, "http://proxy-only.invalid/ok"))
	require.Equal(t, int32(1), remoteDomainHits.Load())

	// 5. Without policy, proxy-only domain works over SOCKS5 ATYP=0x03.
	openOpts := types.DefaultOptions()
	openOpts.Timeout, openOpts.Retries = 3, 0
	openOpts.AliveSocksProxy = socksURL
	openClient := newPolicyTestClient(t, t.Name()+"-open", openOpts, DontFollowRedirect)

	require.Equal(t, "SOCKS5-REMOTE-DNS-OK", doExpectBody(t, openClient, "http://proxy-only.invalid/open"))
	require.Equal(t, int32(2), remoteDomainHits.Load())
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

			doExpectDenied(t, client, "http://127.0.0.2/denied", "127.0.0.2")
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

func TestProxyNetworkPolicy_FailClosedIDNAAllowListAndIPv6Resolution(t *testing.T) {
	t.Run("nil Fastdialer with active IP policy fails closed without OS DNS fallback", func(t *testing.T) {
		var localHits atomic.Int32
		localSrv := startLoopbackServer(t, false, "SHOULD-NOT-REACH", &localHits)
		proxySrv, forwarded := startLocalHTTPProxy(t, map[string]string{"localhost": localSrv.Listener.Addr().String()})

		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveHttpProxy = proxySrv.URL
		opts.ExcludeTargets = []string{"198.51.100.0/24"}
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

		d := protocolstate.GetDialersWithId(opts.ExecutionId)
		d.Lock()
		origFD := d.Fastdialer
		d.Fastdialer = nil
		d.Unlock()
		t.Cleanup(func() {
			d.Lock()
			d.Fastdialer = origFD
			d.Unlock()
		})

		doExpectDenied(t, client, "http://localhost/secret", "localhost")
		require.Zero(t, forwarded.Load(), "missing Fastdialer must fail closed instead of falling back to OS DNS")
		require.Zero(t, localHits.Load())
	})

	t.Run("malformed SOCKS5 addr under active policy returns permanent denial", func(t *testing.T) {
		opts := types.DefaultOptions()
		opts.ExcludeTargets = []string{"198.51.100.0/24"}
		opts.SetExecutionID(t.Name())
		require.NoError(t, protocolstate.Init(opts))
		t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

		err := checkProxiedAddrAllowed(opts, "missing-port")
		require.Error(t, err)
		require.True(t, errkit.IsKind(err, errkit.ErrKindNetworkPermanent), "malformed addr under active policy must be permanent: %v", err)
	})

	t.Run("closed dialer state with configured policy fails closed", func(t *testing.T) {
		proxySrv, forwarded := startLocalHTTPProxy(t, nil)
		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveHttpProxy = proxySrv.URL
		opts.ExcludeTargets = []string{"127.0.0.2"}
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

		protocolstate.Close(opts.ExecutionId)
		doExpectDenied(t, client, "http://proxy-only.invalid/secret", "proxy-only.invalid")
		require.Zero(t, forwarded.Load())
	})

	t.Run("AAAA record matching excluded IPv6 CIDR is denied", func(t *testing.T) {
		dnsAddr, _ := startLocalTestDNS(t, map[string][]string{
			"denied-v6.test.":  {"fd00::1"},
			"allowed-v6.test.": {"2001:db8::1"},
		})
		proxySrv, forwarded := startLocalHTTPProxy(t, nil)

		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveHttpProxy = proxySrv.URL
		opts.ExcludeTargets = []string{"fd00::/8"}
		opts.InternalResolversList = []string{dnsAddr}
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

		doExpectDenied(t, client, "http://denied-v6.test/secret", "denied-v6.test")
		require.Zero(t, forwarded.Load())

		require.Equal(t, "PROXY-SIDE-DNS-OK:allowed-v6.test", doExpectBody(t, client, "http://allowed-v6.test/ok"))
		require.Equal(t, int32(1), forwarded.Load())
	})

	t.Run("Unicode host matching punycode -eh rule is denied", func(t *testing.T) {
		proxySrv, forwarded := startLocalHTTPProxy(t, nil)
		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveHttpProxy = proxySrv.URL
		opts.ExcludeTargets = []string{"xn--bcher-kva.invalid"}
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

		doExpectDenied(t, client, "http://bücher.invalid/secret", "")
		require.Zero(t, forwarded.Load())
	})

	t.Run("IP allow-range policy permits matching resolved IP and denies others", func(t *testing.T) {
		dnsAddr, _ := startLocalTestDNS(t, map[string][]string{
			"allowed.test.": {"93.184.216.34"},
			"other.test.":   {"198.51.100.5"},
		})
		proxySrv, forwarded := startLocalHTTPProxy(t, nil)

		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveHttpProxy = proxySrv.URL
		opts.InternalResolversList = []string{dnsAddr}
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)

		allowNP, err := networkpolicy.New(networkpolicy.Options{AllowList: []string{"93.184.216.0/24"}})
		require.NoError(t, err)
		d := protocolstate.GetDialersWithId(opts.ExecutionId)
		d.Lock()
		d.NetworkPolicy = allowNP
		d.Unlock()

		require.Equal(t, "PROXY-SIDE-DNS-OK:allowed.test", doExpectBody(t, client, "http://allowed.test/ok"))
		require.Equal(t, int32(1), forwarded.Load())

		doExpectDenied(t, client, "http://other.test/secret", "other.test")
		require.Equal(t, int32(1), forwarded.Load())
	})

	t.Run("nil NetworkPolicy allows proxy-only hosts when no policy is active and fails closed when configured", func(t *testing.T) {
		proxySrv, forwarded := startLocalHTTPProxy(t, nil)

		noPolicyOpts := types.DefaultOptions()
		noPolicyOpts.Timeout, noPolicyOpts.Retries = 3, 0
		noPolicyOpts.AliveHttpProxy = proxySrv.URL
		noPolicyClient := newPolicyTestClient(t, t.Name()+"-none", noPolicyOpts, DontFollowRedirect)

		d := protocolstate.GetDialersWithId(noPolicyOpts.ExecutionId)
		d.Lock()
		d.NetworkPolicy = nil
		d.Unlock()

		require.Equal(t, "PROXY-SIDE-DNS-OK:proxy-only.invalid", doExpectBody(t, noPolicyClient, "http://proxy-only.invalid/ok"))
		require.Equal(t, int32(1), forwarded.Load())

		activeOpts := types.DefaultOptions()
		activeOpts.Timeout, activeOpts.Retries = 3, 0
		activeOpts.AliveHttpProxy = proxySrv.URL
		activeOpts.ExcludeTargets = []string{"127.0.0.2"}
		activeClient := newPolicyTestClient(t, t.Name()+"-active", activeOpts, DontFollowRedirect)

		dActive := protocolstate.GetDialersWithId(activeOpts.ExecutionId)
		dActive.Lock()
		dActive.NetworkPolicy = nil
		dActive.Unlock()

		doExpectDenied(t, activeClient, "http://proxy-only.invalid/secret", "proxy-only.invalid")
		require.Equal(t, int32(1), forwarded.Load())
	})

	t.Run("Unicode host honors punycode or Unicode allowlist while deny rules still take precedence", func(t *testing.T) {
		proxySrv, forwarded := startLocalHTTPProxy(t, nil)
		opts := types.DefaultOptions()
		opts.Timeout, opts.Retries = 3, 0
		opts.AliveHttpProxy = proxySrv.URL
		client := newPolicyTestClient(t, t.Name(), opts, DontFollowRedirect)
		d := protocolstate.GetDialersWithId(opts.ExecutionId)

		setPolicy := func(npOpts networkpolicy.Options) {
			np, err := networkpolicy.New(npOpts)
			require.NoError(t, err)
			d.Lock()
			d.NetworkPolicy = np
			d.Unlock()
		}

		// Punycode allowlist permits Unicode form and rejects non-matching hosts.
		setPolicy(networkpolicy.Options{AllowList: []string{`^xn--bcher-kva\.invalid$`}})
		require.Contains(t, doExpectBody(t, client, "http://bücher.invalid/ok"), "PROXY-SIDE-DNS-OK:")
		require.Equal(t, int32(1), forwarded.Load())
		doExpectDenied(t, client, "http://proxy-only.invalid/secret", "proxy-only.invalid")
		require.Equal(t, int32(1), forwarded.Load())

		// Unicode allowlist also permits Unicode form instead of failing on its ASCII form.
		setPolicy(networkpolicy.Options{AllowList: []string{`^bücher\.invalid$`}})
		require.Contains(t, doExpectBody(t, client, "http://bücher.invalid/ok"), "PROXY-SIDE-DNS-OK:")
		require.Equal(t, int32(2), forwarded.Load())

		// Deny rule on punycode form overrides allow rule on Unicode form.
		setPolicy(networkpolicy.Options{
			AllowList: []string{`^bücher\.invalid$`},
			DenyList:  []string{`^xn--bcher-kva\.invalid$`},
		})
		doExpectDenied(t, client, "http://bücher.invalid/secret", "")
		require.Equal(t, int32(2), forwarded.Load())

		// Deny rule on Unicode form also overrides allow rule on punycode form.
		setPolicy(networkpolicy.Options{
			AllowList: []string{`^xn--bcher-kva\.invalid$`},
			DenyList:  []string{`^bücher\.invalid$`},
		})
		doExpectDenied(t, client, "http://bücher.invalid/secret", "")
		require.Equal(t, int32(2), forwarded.Load())
	})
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

	// Plain HTTP proxy requests serialize req.Host into the absolute-form target;
	// overriding req.Host to an excluded host (bare or host:port) must be denied.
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

	// HTTPS CONNECT targets req.URL.Host rather than req.Host, so a Host header
	// override toward an allowed HTTPS target must still be permitted.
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

func TestProxyNetworkPolicy_SOCKS5BlocksPunycodeRedirectMatchingUnicodeRegex(t *testing.T) {
	var secretHits atomic.Int32
	secretSrv := startLoopbackServer(t, false, "EXCLUDED-IDNA-SECRET", &secretHits)
	redirSrv := startLoopbackHandler(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://bücher.invalid/secret", http.StatusFound)
	}))
	socksURL, forwarded := startLocalSOCKS5Proxy(t, map[string]string{
		"xn--bcher-kva.invalid": secretSrv.Listener.Addr().String(),
		"bücher.invalid":        secretSrv.Listener.Addr().String(),
	})

	opts := types.DefaultOptions()
	opts.Timeout, opts.Retries = 3, 0
	opts.AliveSocksProxy = socksURL
	opts.ExcludeTargets = []string{`^bücher\.invalid$`}
	client := newPolicyTestClient(t, t.Name(), opts, FollowAllRedirect)

	doExpectDenied(t, client, redirSrv.URL+"/start", "xn--bcher-kva.invalid")
	require.Zero(t, secretHits.Load(), "punycode SOCKS5 redirect matching Unicode -eh regex must not be contacted")
	require.Equal(t, int32(1), forwarded.Load(), "only the initial redirector hop should reach SOCKS5")

	// Punycode input under AllowList + Unicode DenyList must still deny, while
	// Unicode AllowList alone permits the punycode form.
	d := protocolstate.GetDialersWithId(opts.ExecutionId)
	denyOverAllow, err := networkpolicy.New(networkpolicy.Options{
		AllowList: []string{`^xn--bcher-kva\.invalid$`},
		DenyList:  []string{`^bücher\.invalid$`},
	})
	require.NoError(t, err)
	d.Lock()
	d.NetworkPolicy = denyOverAllow
	d.Unlock()
	doExpectDenied(t, client, "http://xn--bcher-kva.invalid/secret", "xn--bcher-kva.invalid")
	require.Zero(t, secretHits.Load())

	allowUnicode, err := networkpolicy.New(networkpolicy.Options{
		AllowList: []string{`^bücher\.invalid$`},
	})
	require.NoError(t, err)
	d.Lock()
	d.NetworkPolicy = allowUnicode
	d.Unlock()
	require.Equal(t, "EXCLUDED-IDNA-SECRET", doExpectBody(t, client, "http://xn--bcher-kva.invalid/ok"))
	require.Equal(t, int32(1), secretHits.Load())
}
