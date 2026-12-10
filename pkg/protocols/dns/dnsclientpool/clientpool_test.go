package dnsclientpool

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestClientsFollowResolverList(t *testing.T) {
	previousClient := normalClient
	previousPool := clientPool
	t.Cleanup(func() {
		normalClient = previousClient
		clientPool = previousPool
	})
	normalClient = nil
	clientPool = nil

	firstOptions := &types.Options{InternalResolversList: []string{"192.0.2.1:53"}}
	secondOptions := &types.Options{InternalResolversList: []string{"192.0.2.2:53"}}

	require.NoError(t, Init(firstOptions))
	require.NoError(t, Init(secondOptions))

	first, err := Get(firstOptions, &Configuration{})
	require.NoError(t, err)
	second, err := Get(secondOptions, &Configuration{})
	require.NoError(t, err)
	require.NotSame(t, first, second)

	again, err := Get(firstOptions, &Configuration{})
	require.NoError(t, err)
	require.Same(t, first, again)
}

// A template that sets retries above 1 (the default is 3) takes the hashed
// pool path. That client must follow the scan's -r resolver list as well.
func TestHashedClientsFollowResolverList(t *testing.T) {
	previousClient := normalClient
	previousPool := clientPool
	t.Cleanup(func() {
		normalClient = previousClient
		clientPool = previousPool
	})
	normalClient = nil
	clientPool = nil

	firstOptions := &types.Options{InternalResolversList: []string{"192.0.2.1:53"}}
	secondOptions := &types.Options{InternalResolversList: []string{"192.0.2.2:53"}}
	require.NoError(t, Init(firstOptions))

	configuration := &Configuration{Retries: 3}
	first, err := Get(firstOptions, configuration)
	require.NoError(t, err)
	second, err := Get(secondOptions, configuration)
	require.NoError(t, err)
	require.NotSame(t, first, second)

	again, err := Get(firstOptions, configuration)
	require.NoError(t, err)
	require.Same(t, first, again)
}

func TestClientsRespectSocksProxy(t *testing.T) {
	previousClient := normalClient
	previousPool := clientPool
	t.Cleanup(func() {
		normalClient = previousClient
		clientPool = previousPool
	})
	normalClient = nil
	clientPool = nil

	// Local UDP DNS listener to detect direct unproxied leaks.
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = udpPC.Close() })

	var directHits atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, readErr := udpPC.ReadFrom(buf)
			if readErr != nil {
				return
			}
			directHits.Add(1)
			var req dns.Msg
			if req.Unpack(buf[:n]) == nil {
				var resp dns.Msg
				resp.SetReply(&req)
				if wire, packErr := resp.Pack(); packErr == nil {
					_, _ = udpPC.WriteTo(wire, addr)
				}
			}
		}
	}()

	// Local TCP listener acting as the configured SOCKS5 endpoint; closing each
	// accepted socket immediately fails the handshake cleanly while recording
	// that traffic went to the proxy instead of leaking directly over UDP.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxyLn.Close() })

	var proxyHits atomic.Int32
	go func() {
		for {
			conn, acceptErr := proxyLn.Accept()
			if acceptErr != nil {
				return
			}
			proxyHits.Add(1)
			_ = conn.Close()
		}
	}()

	resolver := udpPC.LocalAddr().String()
	proxyURL := "socks5://" + proxyLn.Addr().String()
	directOpts := &types.Options{InternalResolversList: []string{resolver}}
	proxiedOpts := &types.Options{InternalResolversList: []string{resolver}, AliveSocksProxy: proxyURL}

	require.NoError(t, Init(directOpts))
	require.NoError(t, Init(proxiedOpts))

	// Default retries (<= 1) must honor AliveSocksProxy and never leak direct UDP.
	directFast, err := Get(directOpts, &Configuration{Retries: 1})
	require.NoError(t, err)
	proxiedFast, err := Get(proxiedOpts, &Configuration{Retries: 1})
	require.NoError(t, err)
	require.NotSame(t, directFast, proxiedFast, "proxied and direct default clients must not collide in pool")

	again, err := Get(proxiedOpts, &Configuration{Retries: 1})
	require.NoError(t, err)
	require.Same(t, proxiedFast, again)

	_, _ = proxiedFast.Query("example.com", dns.TypeA)
	require.Zero(t, directHits.Load(), "default retries<=1 DNS query leaked directly over UDP bypassing AliveSocksProxy")
	require.GreaterOrEqual(t, proxyHits.Load(), int32(1), "default retries<=1 DNS query must dial configured SOCKS5 proxy")

	// Configuration.Proxy must also work when AliveSocksProxy is unset on Options,
	// while operator AliveSocksProxy wins when both are set.
	cfgProxied, err := Get(directOpts, &Configuration{Retries: 1, Proxy: proxyURL})
	require.NoError(t, err)
	require.Same(t, proxiedFast, cfgProxied)
	bothProxied, err := Get(proxiedOpts, &Configuration{Retries: 1, Proxy: "socks5://127.0.0.1:1"})
	require.NoError(t, err)
	require.Same(t, proxiedFast, bothProxied, "scan-level AliveSocksProxy must take precedence over Configuration.Proxy")

	// Hashed slow path (retries > 1) must isolate AliveSocksProxy and dial the proxy.
	directSlow, err := Get(directOpts, &Configuration{Retries: 3})
	require.NoError(t, err)
	proxiedSlow, err := Get(proxiedOpts, &Configuration{Retries: 3})
	require.NoError(t, err)
	require.NotSame(t, directSlow, proxiedSlow, "proxied and direct hashed clients must not collide in pool")

	beforeSlow := proxyHits.Load()
	_, _ = proxiedSlow.Query("example.com", dns.TypeA)
	require.Zero(t, directHits.Load(), "hashed retries>1 DNS query leaked directly over UDP")
	require.Greater(t, proxyHits.Load(), beforeSlow, "hashed retries>1 DNS query must dial configured SOCKS5 proxy")

	// Policy-resolver path (doh/dot + network resolvers) must isolate by proxy,
	// honor Configuration.Proxy fallback, and route network queries via proxy.
	policyDirectOpts := &types.Options{ExecutionId: "dns-policy-proxy-test"}
	policyProxiedOpts := &types.Options{ExecutionId: "dns-policy-proxy-test", AliveSocksProxy: proxyURL}
	t.Cleanup(func() { Close("dns-policy-proxy-test") })
	policyCfg := &Configuration{Retries: 2, Resolvers: []string{resolver, "dot:192.0.2.1:853"}}
	policyDirect, err := Get(policyDirectOpts, policyCfg)
	require.NoError(t, err)
	policyProxied, err := Get(policyProxiedOpts, policyCfg)
	require.NoError(t, err)
	require.NotSame(t, policyDirect, policyProxied, "policy clients with different proxies must not collide")

	beforePolicy := proxyHits.Load()
	_, _ = policyProxied.Query("example.com", dns.TypeA)
	require.Zero(t, directHits.Load(), "policy-client network DNS query leaked directly over UDP")
	require.Greater(t, proxyHits.Load(), beforePolicy, "policy-client network DNS query must dial configured SOCKS5 proxy")

	policyCfgProxied, err := Get(policyDirectOpts, &Configuration{Retries: 2, Resolvers: []string{resolver, "dot:192.0.2.1:853"}, Proxy: proxyURL})
	require.NoError(t, err)
	require.NotSame(t, policyDirect, policyCfgProxied)
	beforePolicyCfg := proxyHits.Load()
	_, _ = policyCfgProxied.Query("example.com", dns.TypeA)
	require.Zero(t, directHits.Load(), "policy-client Configuration.Proxy query leaked directly over UDP")
	require.Greater(t, proxyHits.Load(), beforePolicyCfg, "policy-client Configuration.Proxy query must dial configured SOCKS5 proxy")

	// Positive control: direct client still resolves against the local UDP listener.
	resp, err := directFast.Query("example.com", dns.TypeA)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.GreaterOrEqual(t, directHits.Load(), int32(1))

	// DoT/DoH with Configuration.Proxy (and empty AliveSocksProxy) must dial the
	// proxy while still enforcing the execution network policy.
	dotExecOpts := types.DefaultOptions()
	dotExecOpts.SetExecutionID("dns-policy-dot-cfg-proxy")
	dotExecOpts.ExcludeTargets = []string{"127.0.0.2"}
	require.NoError(t, protocolstate.Init(dotExecOpts))
	t.Cleanup(func() {
		Close(dotExecOpts.ExecutionId)
		protocolstate.Close(dotExecOpts.ExecutionId)
	})
	dotAllowed, err := Get(dotExecOpts, &Configuration{Retries: 1, Resolvers: []string{"dot:127.0.0.1:853"}, Proxy: proxyURL})
	require.NoError(t, err)
	beforeDot := proxyHits.Load()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, _ = dotAllowed.Do(q)
	require.Greater(t, proxyHits.Load(), beforeDot, "DoT query with Configuration.Proxy must dial configured proxy")

	dotDenied, err := Get(dotExecOpts, &Configuration{Retries: 1, Resolvers: []string{"dot:127.0.0.2:853"}, Proxy: proxyURL})
	require.NoError(t, err)
	beforeDeniedDot := proxyHits.Load()
	_, _ = dotDenied.Do(q)
	require.Equal(t, beforeDeniedDot, proxyHits.Load(), "DoT query to excluded resolver must be blocked before dialing proxy")

	dotUnresolved, err := Get(dotExecOpts, &Configuration{Retries: 1, Resolvers: []string{"dot:nonexistent.invalid:853"}, Proxy: proxyURL})
	require.NoError(t, err)
	beforeUnresolvedDot := proxyHits.Load()
	_, _ = dotUnresolved.Do(q)
	require.Equal(t, beforeUnresolvedDot, proxyHits.Load(), "DoT hostname without validated IP must fail closed before dialing proxy")
}

func TestProxiedClientBoundsSilentSocksHandshake(t *testing.T) {
	previousClient := normalClient
	previousPool := clientPool
	t.Cleanup(func() {
		normalClient = previousClient
		clientPool = previousPool
	})
	normalClient = nil
	clientPool = nil

	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = silentLn.Close()
	})
	go func() {
		for {
			conn, acceptErr := silentLn.Accept()
			if acceptErr != nil {
				return
			}
			// Hold open without answering the SOCKS5 greeting to verify Timeout bounds the dial.
			go func(c net.Conn) {
				<-done
				_ = c.Close()
			}(conn)
		}
	}()

	opts := &types.Options{
		InternalResolversList: []string{"192.0.2.1:53"},
		AliveSocksProxy:       "socks5://" + silentLn.Addr().String(),
	}
	client, err := Get(opts, &Configuration{Retries: 1})
	require.NoError(t, err)

	start := time.Now()
	_, queryErr := client.Query("example.com", dns.TypeA)
	require.Error(t, queryErr)
	require.Less(t, time.Since(start), 8*time.Second, "proxied DNS query must not hang indefinitely on silent SOCKS5 proxy")
}
