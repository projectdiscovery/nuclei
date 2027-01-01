package httpclientpool

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
	"golang.org/x/net/idna"
	"golang.org/x/net/proxy"
	"golang.org/x/net/publicsuffix"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpcache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	httputil "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/rawhttp"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
)

var connStats ConnectionStats

// perHostConnStats buckets connection reuse per normalized host alongside the
// global connStats counters. It is populated from the same httptrace.GotConn
// hook in connTrackingTransport, so per-host visibility adds no extra trace
// plumbing or second round-trip wrapper. Reads are lock-free (sync.Map) and
// each bucket uses atomics, keeping the hot path cheap.
var perHostConnStats sync.Map // map[string]*hostConnStat

// ConnectionStats tracks HTTP connection reuse across the scan.
type ConnectionStats struct {
	New    atomic.Int64
	Reused atomic.Int64
}

// hostConnStat holds per-host new/reused connection counters.
type hostConnStat struct {
	New    atomic.Int64
	Reused atomic.Int64
}

// PerHostConnStat is a point-in-time snapshot of a single host's connection reuse.
type PerHostConnStat struct {
	Host   string
	New    int64
	Reused int64
}

// recordHostConn records a connection event for a single host. It is called
// from the global GotConn hook so the global and per-host views stay in sync.
func recordHostConn(host string, reused bool) {
	if host == "" {
		return
	}
	v, ok := perHostConnStats.Load(host)
	if !ok {
		v, _ = perHostConnStats.LoadOrStore(host, &hostConnStat{})
	}
	hs := v.(*hostConnStat)
	if reused {
		hs.Reused.Add(1)
	} else {
		hs.New.Add(1)
	}
}

// GetPerHostConnectionStats returns a snapshot of per-host connection reuse.
func GetPerHostConnectionStats() []PerHostConnStat {
	var out []PerHostConnStat
	perHostConnStats.Range(func(k, v any) bool {
		hs := v.(*hostConnStat)
		out = append(out, PerHostConnStat{
			Host:   k.(string),
			New:    hs.New.Load(),
			Reused: hs.Reused.Load(),
		})
		return true
	})
	return out
}

// GetConnectionStats returns the current connection statistics.
//
// NOTE: counters are package-global and accumulate across in-process scans.
// Callers running multiple SDK/embedded executions in the same process should
// invoke ResetConnectionStats() at the start of each run to avoid reporting
// totals that mix results from earlier runs.
func GetConnectionStats() (newConns, reused int64) {
	return connStats.New.Load(), connStats.Reused.Load()
}

// ResetConnectionStats clears the package-global new/reused connection counters
// (both the global totals and the per-host breakdown). Intended to be called at
// the start of an execution to scope the metrics to a single run.
func ResetConnectionStats() {
	connStats.New.Store(0)
	connStats.Reused.Store(0)
	perHostConnStats.Range(func(k, _ any) bool {
		perHostConnStats.Delete(k)
		return true
	})
}

// connTrackingTransport wraps an http.RoundTripper to track connection reuse
// via httptrace. Every request gets a GotConn callback that increments the
// appropriate counter before delegating to the underlying transport.
type connTrackingTransport struct {
	base http.RoundTripper
}

func (t *connTrackingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Compute the host key once (URL is already parsed) so the GotConn hook can
	// update both the global counters and the per-host bucket from one trace.
	host := normalizeHost(req.URL)
	var used atomic.Pointer[desyncConn]
	var generation atomic.Uint64
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				connStats.Reused.Add(1)
			} else {
				connStats.New.Add(1)
			}
			recordHostConn(host, info.Reused)
			if tracked, ok := info.Conn.(*desyncConn); ok {
				generation.Store(tracked.markBusy())
				used.Store(tracked)
			}
		},
		PutIdleConn: func(err error) {
			if err != nil {
				return
			}
			if tracked := used.Load(); tracked != nil {
				tracked.markIdle(generation.Load())
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := t.base.RoundTrip(req)
	// A tracked connection is not a *tls.Conn, and that is the only type
	// net/http reads handshake metadata from, so it leaves resp.TLS nil over
	// HTTPS. Restore it from the connection that served this exchange, which
	// is what enrichEventWithTLSMetadata and the DSL fields depend on, and do
	// it before the 3xx below is copied so the kept copy carries it too.
	if err == nil && resp != nil && resp.TLS == nil {
		if tracked := used.Load(); tracked != nil {
			if state, ok := tracked.tlsState(); ok {
				resp.TLS = &state
			}
		}
	}
	// A redirect whose Location the client cannot parse comes back to the caller
	// as an error with no response, so the 3xx the server sent is kept here for
	// the caller to report instead (#9203).
	resp = captureUnresolvableRedirect(req, resp)
	return resp, err
}

// Unwrap returns the underlying transport.
func (t *connTrackingTransport) Unwrap() http.RoundTripper {
	return t.base
}

func (t *connTrackingTransport) CloseIdleConnections() {
	type closeIdler interface{ CloseIdleConnections() }
	if ci, ok := t.base.(closeIdler); ok {
		ci.CloseIdleConnections()
	}
}

// ConnectionConfiguration contains the custom configuration options for a connection
type ConnectionConfiguration struct {
	// DisableKeepAlive of the connection
	DisableKeepAlive bool
	// CustomMaxTimeout is the custom timeout for the connection
	// This overrides all other timeouts and is used for accurate time based fuzzing.
	CustomMaxTimeout time.Duration
	cookiejar        *cookiejar.Jar
	jarOverride      http.CookieJar
	mu               sync.RWMutex
}

func (cc *ConnectionConfiguration) SetCookieJar(cookiejar *cookiejar.Jar) {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	cc.cookiejar = cookiejar
}

// SetIsolatedCookieJar sets a custom http.CookieJar implementation that takes
// precedence over cookiejar for this connection configuration.
func (cc *ConnectionConfiguration) SetIsolatedCookieJar(jar http.CookieJar) {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	cc.jarOverride = jar
}

func (cc *ConnectionConfiguration) GetCookieJar() *cookiejar.Jar {
	cc.mu.RLock()
	defer cc.mu.RUnlock()

	return cc.cookiejar
}

// GetActiveCookieJar returns the explicit http.CookieJar configured on this
// connection configuration, preferring jarOverride over cookiejar.
func (cc *ConnectionConfiguration) GetActiveCookieJar() http.CookieJar {
	cc.mu.RLock()
	defer cc.mu.RUnlock()

	if cc.jarOverride != nil {
		return cc.jarOverride
	}
	if cc.cookiejar != nil {
		return cc.cookiejar
	}
	return nil
}

func (cc *ConnectionConfiguration) HasCookieJar() bool {
	cc.mu.RLock()
	defer cc.mu.RUnlock()

	return cc.cookiejar != nil || cc.jarOverride != nil
}

// Configuration contains the custom configuration options for a client
type Configuration struct {
	// Threads contains the threads for the client
	Threads int
	// MaxRedirects is the maximum number of redirects to follow
	MaxRedirects int
	// NoTimeout disables http request timeout for context based usage
	NoTimeout bool
	// NoChainTimeout leaves the client without a clock of its own, so the
	// caller's deadline is the only bound on the whole redirect chain. The
	// reasoning is on sendDeadline in pkg/protocols/http.
	NoChainTimeout bool
	// DisableCookie disables cookie reuse for the http client (cookiejar impl)
	DisableCookie bool
	// DisableHTTPCache disables HTTP caching for this client instance
	DisableHTTPCache bool
	// FollowRedirects specifies the redirects flow
	RedirectFlow RedirectFlow
	// Connection defines custom connection configuration
	Connection *ConnectionConfiguration
	// ResponseHeaderTimeout is the timeout for response body to be read from the server
	ResponseHeaderTimeout time.Duration
}

func (c *Configuration) Clone() *Configuration {
	clone := *c
	if c.Connection != nil {
		cloneConnection := &ConnectionConfiguration{
			DisableKeepAlive: c.Connection.DisableKeepAlive,
			CustomMaxTimeout: c.Connection.CustomMaxTimeout,
		}
		if c.Connection.GetCookieJar() != nil {
			cookiejar := *c.Connection.GetCookieJar()
			cloneConnection.SetCookieJar(&cookiejar)
		}
		if c.Connection.jarOverride != nil {
			cloneConnection.SetIsolatedCookieJar(c.Connection.jarOverride)
		}
		clone.Connection = cloneConnection
	}

	return &clone
}

// Hash returns the hash of the configuration to allow client pooling
func (c *Configuration) Hash() string {
	builder := &strings.Builder{}
	builder.Grow(16)
	builder.WriteString("t")
	builder.WriteString(strconv.Itoa(c.Threads))
	builder.WriteString("m")
	builder.WriteString(strconv.Itoa(c.MaxRedirects))
	builder.WriteString("n")
	builder.WriteString(strconv.FormatBool(c.NoTimeout))
	builder.WriteString("N")
	builder.WriteString(strconv.FormatBool(c.NoChainTimeout))
	builder.WriteString("f")
	builder.WriteString(strconv.Itoa(int(c.RedirectFlow)))
	builder.WriteString("r")
	builder.WriteString(strconv.FormatBool(c.DisableCookie))
	builder.WriteString("h")
	builder.WriteString(strconv.FormatBool(c.DisableHTTPCache))
	builder.WriteString("c")
	builder.WriteString(strconv.FormatBool(c.Connection != nil))
	if c.Connection != nil {
		// keep-alive flag must participate in the hash; otherwise two
		// configurations differing only in DisableKeepAlive will collide and
		// return a cached client with the wrong connection-reuse semantics.
		builder.WriteString("d")
		builder.WriteString(strconv.FormatBool(c.Connection.DisableKeepAlive))
		if c.Connection.CustomMaxTimeout > 0 {
			builder.WriteString("k")
			builder.WriteString(c.Connection.CustomMaxTimeout.String())
		}
	}
	builder.WriteString("r")
	builder.WriteString(strconv.FormatInt(int64(c.ResponseHeaderTimeout.Seconds()), 10))
	hash := builder.String()
	return hash
}

// HasStandardOptions checks whether the configuration requires custom settings
func (c *Configuration) HasStandardOptions() bool {
	return c.Threads == 0 && c.MaxRedirects == 0 && c.RedirectFlow == DontFollowRedirect && c.DisableCookie && c.Connection == nil && !c.NoTimeout && !c.NoChainTimeout && c.ResponseHeaderTimeout == 0 && !c.DisableHTTPCache
}

// GetRawHTTP returns the rawhttp request client
func GetRawHTTP(options *protocols.ExecutorOptions) *rawhttp.Client {
	dialers := protocolstate.GetDialersWithId(options.Options.ExecutionId)
	if dialers == nil {
		panic("dialers not initialized for execution id: " + options.Options.ExecutionId)
	}

	// Lock the dialers to avoid a race when setting RawHTTPClient
	dialers.Lock()
	defer dialers.Unlock()

	if dialers.RawHTTPClient != nil {
		return dialers.RawHTTPClient
	}

	rawHttpOptionsCopy := *rawhttp.DefaultOptions
	if options.Options.AliveHttpProxy != "" {
		rawHttpOptionsCopy.Proxy = options.Options.AliveHttpProxy
	} else if options.Options.AliveSocksProxy != "" {
		rawHttpOptionsCopy.Proxy = options.Options.AliveSocksProxy
	} else if dialers.Fastdialer != nil {
		rawHttpOptionsCopy.FastDialer = dialers.Fastdialer
	}
	rawHttpOptionsCopy.Timeout = options.Options.GetTimeouts().HttpTimeout
	dialers.RawHTTPClient = rawhttp.NewClient(&rawHttpOptionsCopy)
	return dialers.RawHTTPClient
}

// defaultIdleConnPoolSize is the floor for the per-host idle connection pool.
//
// The pool has to cover the connections the transport has OPEN against a host
// at once, and that is not the same as the number of requests in flight.
// http.Transport starts a dial whenever a request does not find an idle
// connection immediately; if one frees up first the request takes it and the
// racing dial still completes, so a scan holds many more connections than it
// has simultaneous requests. Measured against a keep-alive target at -c 25:
// requests in flight peaked at 22-31, while open connections peaked at 121-178.
//
// http.Transport closes a connection returned to a host whose idle pool is
// already full, so a pool sized to the nominal concurrency discards most of
// those and the next request dials again: 3,070 connections for 5,388 requests
// at a pool of 25, against 414 at 500.
//
// A pool that is never filled costs nothing -- it is a ceiling on retained
// connections, not an allocation; the transport only ever holds connections it
// actually opened and reaps them after IdleConnTimeout. 500 is the value this
// used before the per-host client pool was introduced.
const defaultIdleConnPoolSize = 500

// idleConnPoolSize returns the per-host idle connection pool size for a client.
//
// templateThreads (-c) and requestThreads (a template's own payload
// parallelism) only ever raise the floor. Neither may lower it: -c is not an
// upper bound on open connections (see above), and a template that declares two
// payload threads must not shrink a pool shared with everything else running
// against that host.
func idleConnPoolSize(templateThreads, requestThreads int) int {
	size := defaultIdleConnPoolSize
	if templateThreads > size {
		size = templateThreads
	}
	if requestThreads > size {
		size = requestThreads
	}
	return size
}

// Get creates or gets a client for the protocol based on custom configuration.
// The host parameter scopes the client to a specific target, enabling per-host
// connection reuse with keep-alive. Pass an empty string for non-scanning uses.
func Get(options *types.Options, configuration *Configuration, host string) (*retryablehttp.Client, error) {
	return wrappedGet(options, configuration, host)
}

// wrappedGet wraps a get operation without normal client check
func wrappedGet(options *types.Options, configuration *Configuration, host string) (*retryablehttp.Client, error) {
	dialers := protocolstate.GetDialersWithId(options.ExecutionId)
	if dialers == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", options.ExecutionId)
	}
	pool := dialers.HTTPClientPool

	// Explicit per-request cookie jars always bypass the client cache so
	// session state is never leaked into the shared pool; they still share
	// the pooled per-host transport below.
	hasExplicitJar := configuration.Connection != nil && configuration.Connection.HasCookieJar()

	clientKey := configuration.Hash()
	if host != "" {
		clientKey += ":" + host
	}

	// A host caught sending unsolicited idle responses gets its own cache
	// entry, so the keep-alive client already cached for it is not reused.
	noReuse := IsHostDesynced(options, host)
	if noReuse {
		clientKey += ":noreuse"
	}

	// Fast path: lock-free cache hit.
	if !hasExplicitJar {
		if client, ok := pool.GetClient(clientKey); ok {
			return client, nil
		}
	}

	// Each client is scoped to a single host, so we optimize for connection
	// reuse: keep-alive always on, small idle pool, and an idle timeout that
	// lets the transport reclaim unused connections automatically.
	retryableHttpOptions := retryablehttp.DefaultOptionsSingle
	retryableHttpOptions.NoAdjustTimeout = true
	retryableHttpOptions.RetryWaitMax = 10 * time.Second
	retryableHttpOptions.RetryMax = options.Retries
	retryableHttpOptions.Timeout = time.Duration(options.Timeout) * time.Second
	if configuration.ResponseHeaderTimeout > 0 && configuration.ResponseHeaderTimeout > retryableHttpOptions.Timeout {
		retryableHttpOptions.Timeout = configuration.ResponseHeaderTimeout
	}
	// A clock here would charge a hop's rate-limit queueing to the exchange, so
	// the caller's deadline covers the chain instead (see sendDeadline in
	// pkg/protocols/http).
	if configuration.NoChainTimeout {
		retryableHttpOptions.Timeout = 0
	}
	if options.EnableHTTPCache && !configuration.DisableHTTPCache {
		retryableHttpOptions.WrapTransport = httpcache.NewTransportWrapper()
	}

	maxIdleConnsPerHost := idleConnPoolSize(options.TemplateThreads, configuration.Threads)
	maxIdleConns := maxIdleConnsPerHost
	maxConnsPerHost := 0 // unlimited by default; the SPM handler controls concurrency

	disableKeepAlives := noReuse ||
		(configuration.Connection != nil && configuration.Connection.DisableKeepAlive)

	responseHeaderTimeout := options.GetTimeouts().HttpResponseHeaderTimeout
	if configuration.ResponseHeaderTimeout != 0 {
		responseHeaderTimeout = configuration.ResponseHeaderTimeout
	}
	if responseHeaderTimeout < retryableHttpOptions.Timeout {
		responseHeaderTimeout = retryableHttpOptions.Timeout
	}
	if configuration.Connection != nil && configuration.Connection.CustomMaxTimeout > 0 {
		responseHeaderTimeout = configuration.Connection.CustomMaxTimeout
	}

	// Transports are pooled separately from clients: only parameters that
	// actually live on http.Transport participate in the key, so clients
	// that differ in client-level settings (redirect policy, cookies,
	// timeout) still share a single connection pool per host.
	transportKey := transportHash(host, disableKeepAlives, maxIdleConns, maxIdleConnsPerHost, maxConnsPerHost, responseHeaderTimeout)

	createTransport := func() (http.RoundTripper, error) {
		tlsConfig, err := NewTLSConfig(options)
		if err != nil {
			return nil, err
		}

		// Wrap keep-alive dials so an idle leftover can close the connection
		// and quarantine the host. Proxies are left alone: CONNECT is performed
		// by net/http outside a round trip we can mark busy/idle.
		proxied := options.AliveHttpProxy != "" || options.AliveSocksProxy != ""
		trackDesync := func(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
			if disableKeepAlives || proxied {
				return dial
			}
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)
				if err != nil {
					return conn, err
				}
				return newDesyncConn(conn, addr, func(host string) {
					if dialers.HTTPDesyncHosts != nil {
						dialers.HTTPDesyncHosts.Store(host, desyncedHostTTL)
					}
					countDesyncedResponse()
				}), nil
			}
		}

		hasNetworkPolicy := options.RestrictLocalNetworkAccess || len(options.ExcludeTargets) > 0
		guardDialHost := func(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
			if !hasNetworkPolicy {
				return dial
			}
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				if _, ok := parsePolicyHost(addr); !ok {
					return nil, errkit.FromError(protocolstate.ErrHostDenied.Msgf(addr)).SetKind(errkit.ErrKindNetworkPermanent)
				}
				return dial(ctx, network, addr)
			}
		}

		proxyTLSAddr := httpsProxyAddr(options.AliveHttpProxy)
		transport := &http.Transport{
			ForceAttemptHTTP2: options.ForceAttemptHTTP2,
			DialContext:       guardDialHost(trackDesync(dialers.Fastdialer.Dial)),
			DialTLSContext: guardDialHost(trackDesync(func(ctx context.Context, network, addr string) (net.Conn, error) {
				if options.VerifyTLS {
					if proxyTLSAddr != "" && addr == proxyTLSAddr {
						// net/http dials an https proxy here too: its
						// certificate is checked against the proxy's name,
						// never the target's -sni or @tls-sni
						return dialVerifiedProxyTLS(ctx, dialers.Fastdialer.Dial, network, addr, nil, options.GetTimeouts().DialTimeout)
					}
					return dialVerifiedTLS(ctx, dialers.Fastdialer.Dial, network, addr, tlsConfig, options.GetTimeouts().DialTimeout)
				}
				if options.TlsImpersonate {
					return dialers.Fastdialer.DialTLSWithConfigImpersonate(ctx, network, addr, tlsConfig, impersonate.Random, nil)
				}
				if options.HasClientCertificates() || options.ForceAttemptHTTP2 {
					return dialers.Fastdialer.DialTLSWithConfig(ctx, network, addr, tlsConfig)
				}
				return dialers.Fastdialer.DialTLS(ctx, network, addr)
			})),
			MaxIdleConns:          maxIdleConns,
			MaxIdleConnsPerHost:   maxIdleConnsPerHost,
			MaxConnsPerHost:       maxConnsPerHost,
			TLSClientConfig:       tlsConfig,
			DisableKeepAlives:     disableKeepAlives,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: responseHeaderTimeout,
		}

		// When a network policy is active, SOCKS proxies route through
		// dialers.Fastdialer (wired with options.AliveSocksProxy in
		// protocolstate.Init). Without policy flags, keep the legacy SOCKS
		// dialer so hostnames resolve on the proxy rather than locally.
		if options.AliveHttpProxy != "" {
			if proxyURL, err := url.Parse(options.AliveHttpProxy); err == nil {
				baseProxy := http.ProxyURL(proxyURL)
				if hasNetworkPolicy {
					executionID := options.ExecutionId
					transport.Proxy = func(req *http.Request) (*url.URL, error) {
						if err := checkHTTPProxyRequestAllowed(executionID, req); err != nil {
							return nil, err
						}
						return baseProxy(req)
					}
				} else {
					transport.Proxy = baseProxy
				}
			}
		} else if options.AliveSocksProxy != "" && !hasNetworkPolicy {
			socksURL, proxyErr := url.Parse(options.AliveSocksProxy)
			if proxyErr != nil {
				return nil, proxyErr
			}

			dialer, err := proxy.FromURL(socksURL, proxy.Direct)
			if err != nil {
				return nil, err
			}

			dc := dialer.(interface {
				DialContext(ctx context.Context, network, addr string) (net.Conn, error)
			})

			transport.DialContext = dc.DialContext
			transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if options.VerifyTLS {
					return dialVerifiedTLS(ctx, dc.DialContext, network, addr, tlsConfig, options.GetTimeouts().DialTimeout)
				}
				// upgrade proxy connection to tls
				conn, err := dc.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				cfg := tlsConfig.Clone()
				if cfg.ServerName == "" {
					// addr should be in form of host:port already set from canonicalAddr
					host, _, err := net.SplitHostPort(addr)
					if err != nil {
						_ = conn.Close()
						return nil, err
					}
					cfg.ServerName = host
				}
				return tls.Client(conn, cfg), nil
			}
		}

		tracking := &connTrackingTransport{base: transport}
		if shared := getSharedResponses(options); shared != nil {
			return &sharingTransport{base: tracking, shared: shared}, nil
		}
		return tracking, nil
	}
	redirectFlow := configuration.RedirectFlow
	maxRedirects := configuration.MaxRedirects

	if options.ShouldFollowHTTPRedirects() {
		switch {
		case options.FollowHostRedirects:
			redirectFlow = FollowSameHostRedirect
		default:
			redirectFlow = FollowAllRedirect
		}
		if options.MaxRedirects > 0 {
			maxRedirects = options.MaxRedirects
		}
	}
	if options.DisableRedirects {
		options.FollowRedirects = false
		options.FollowHostRedirects = false
		redirectFlow = DontFollowRedirect
		maxRedirects = 0
	}

	createClient := func(rt http.RoundTripper) (*retryablehttp.Client, error) {
		// Each per-host client gets its own default cookie jar. This is safe
		// because cookies are domain-scoped per RFC 6265, and same-host iterations
		// (workflows, multi-step templates) hit the same cached client so cookies
		// are retained across requests. Explicit jars from input.CookieJar bypass
		// the client cache for full isolation.
		var jar http.CookieJar
		if hasExplicitJar {
			jar = configuration.Connection.GetActiveCookieJar()
		} else if !configuration.DisableCookie {
			var err error
			if jar, err = cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List}); err != nil {
				return nil, errors.Wrap(err, "could not create cookiejar")
			}
		}

		httpclient := &http.Client{
			Transport:     rt,
			CheckRedirect: makeCheckRedirectFunc(redirectFlow, maxRedirects),
		}
		if !configuration.NoTimeout && !configuration.NoChainTimeout {
			httpclient.Timeout = options.GetTimeouts().HttpTimeout
			if configuration.Connection != nil && configuration.Connection.CustomMaxTimeout > 0 {
				httpclient.Timeout = configuration.Connection.CustomMaxTimeout
			}
		}
		client := retryablehttp.NewWithHTTPClient(httpclient, retryableHttpOptions)
		// A retry resends the same request, and the body it hands the transport
		// is a cursor that rewinds only once a read reaches EOF. An attempt that
		// stopped partway through the body therefore leaves the cursor mid-body,
		// and the retry carries a body that does not match its Content-Length,
		// which the transport rejects. Start every attempt after the first from
		// GetBody so the whole body is sent again.
		client.RequestLogHook = func(req *http.Request, attempt int) {
			if attempt > 0 && req.GetBody != nil {
				if body, err := req.GetBody(); err == nil {
					req.Body = body
				}
			}
			if client.HTTPClient.Jar != nil {
				// net/http appends jar cookies to the request header. Remove
				// conflicts before each attempt so captured cookies cannot mask
				// reissued values.
				removeJarCookieConflicts(req, client.HTTPClient.Jar)
			}
		}
		if jar != nil {
			client.HTTPClient.Jar = jar
			checkRedirect := client.HTTPClient.CheckRedirect
			client.HTTPClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				if err := checkRedirect(req, via); err != nil {
					return err
				}
				removeJarCookieConflicts(req, client.HTTPClient.Jar)
				return nil
			}
		}
		client.CheckRetry = stopRetryOnHeldRedirect(retryablehttp.HostSprayRetryPolicy())
		return client, nil
	}

	if hasExplicitJar {
		rt, err := pool.GetOrCreateTransport(transportKey, createTransport)
		if err != nil {
			return nil, err
		}
		return createClient(rt)
	}
	// Singleflight creation: concurrent first requests to the same host build
	// exactly one client instead of racing Get/Set and orphaning transports.
	return pool.GetOrCreateClient(clientKey, transportKey, createTransport, createClient)
}

func removeJarCookieConflicts(req *http.Request, jar http.CookieJar) {
	headers := req.Header.Values("Cookie")
	if len(headers) == 0 || req.URL == nil || jar == nil {
		return
	}
	cookies := jar.Cookies(httputil.CookieURL(req))
	if len(cookies) == 0 {
		return
	}
	names := make(map[string]struct{}, len(cookies))
	for _, cookie := range cookies {
		names[cookie.Name] = struct{}{}
	}
	// AddCookie uses only the first header value. Combine multiple Cookie
	// headers so unrelated captured cookies are retained when the jar is added.
	changed := len(headers) > 1
	var retainedHeaders []string
	for _, header := range headers {
		parts := httputil.SplitCookieHeader(header)
		retained := parts[:0]
		for _, part := range parts {
			name, _, _ := strings.Cut(part, "=")
			name = strings.TrimSpace(name)
			if _, ok := names[name]; ok && !authx.IsAuthCookie(req.Context(), name) {
				changed = true
				continue
			}
			// Keep raw values: parsing and reserializing cookies would discard
			// malformed values that can be intentional fuzzing payloads.
			retained = append(retained, part)
		}
		if len(retained) > 0 {
			retainedHeaders = append(retainedHeaders, strings.TrimLeft(strings.Join(retained, ";"), " \t"))
		}
	}
	if changed {
		if len(retainedHeaders) == 0 {
			req.Header.Del("Cookie")
		} else {
			req.Header.Set("Cookie", strings.Join(retainedHeaders, "; "))
		}
	}
}

// sharedTLSSessionCache is shared by all pooled transports so TLS session
// resumption survives transport eviction/re-creation, and a single bounded
// LRU replaces a 128-entry cache per host client.
var sharedTLSSessionCache = tls.NewLRUClientSessionCache(2048)

// transportHash identifies a shareable transport. Only parameters that live
// on http.Transport participate; everything else (redirects, cookie jars,
// client timeouts) is layered on top by the per-configuration client.
func transportHash(host string, disableKeepAlives bool, maxIdleConns, maxIdleConnsPerHost, maxConnsPerHost int, responseHeaderTimeout time.Duration) string {
	builder := &strings.Builder{}
	builder.Grow(len(host) + 32)
	builder.WriteString(host)
	builder.WriteString("|ka")
	builder.WriteString(strconv.FormatBool(!disableKeepAlives))
	builder.WriteString("|i")
	builder.WriteString(strconv.Itoa(maxIdleConns))
	builder.WriteString("|ih")
	builder.WriteString(strconv.Itoa(maxIdleConnsPerHost))
	builder.WriteString("|ch")
	builder.WriteString(strconv.Itoa(maxConnsPerHost))
	builder.WriteString("|rht")
	builder.WriteString(strconv.FormatInt(int64(responseHeaderTimeout), 10))
	return builder.String()
}

type RedirectFlow uint8

const (
	DontFollowRedirect RedirectFlow = iota
	FollowSameHostRedirect
	FollowAllRedirect
	FollowSameSchemeRedirect
	// FollowSameHostSameSchemeRedirect follows a redirect only when it stays on
	// the host and the scheme of the previous hop.
	FollowSameHostSameSchemeRedirect
)

const defaultMaxRedirects = 10

type checkRedirectFunc func(req *http.Request, via []*http.Request) error

type redirectBackoffWaitKey struct{}

// WithRedirectBackoff attaches a per-host backoff wait callback to ctx so
// CheckRedirect paces cross-host redirects before following them.
func WithRedirectBackoff(ctx context.Context, wait func(context.Context, string) error) context.Context {
	if wait == nil {
		return ctx
	}
	return context.WithValue(ctx, redirectBackoffWaitKey{}, wait)
}

type redirectRateLimitKey struct{}

// WithRedirectRateLimit attaches a rate-limit take to ctx so CheckRedirect
// sends every redirect it follows through the same limiter as the request that
// led to it. Without it a chain of redirects leaves the configured rate limit
// behind: the limit is taken once per request, and the hops are requests too.
func WithRedirectRateLimit(ctx context.Context, take func(context.Context, string) error) context.Context {
	if take == nil {
		return ctx
	}
	return context.WithValue(ctx, redirectRateLimitKey{}, take)
}

// waitRedirectRateLimit takes a rate-limit slot for a redirect about to be
// sent, and reports the cancellation of the scan as the reason to stop.
func waitRedirectRateLimit(req *http.Request) error {
	if req == nil || req.URL == nil {
		return nil
	}
	take, _ := req.Context().Value(redirectRateLimitKey{}).(func(context.Context, string) error)
	if take == nil {
		return nil
	}
	// The wait is the limiter's time, not the host's, so the caller's clock stops
	// for it and starts again with the wait added back. Left running, the clock
	// would cancel a hop whose wait is longer than what is left of the budget,
	// and the redirect target would never be requested.
	deadline, _ := req.Context().Value(redirectDeadlineKey{}).(RedirectDeadline)
	if deadline != nil {
		deadline.Pause()
	}
	started := time.Now()
	err := take(req.Context(), req.URL.String())
	waited := time.Since(started)
	if deadline != nil {
		deadline.Resume(waited)
	}
	return err
}

type redirectDeadlineKey struct{}

// RedirectDeadline is the caller's chain deadline as a redirect sees it. The
// wait a hop serves for its rate-limit slot is the limiter's time, not the
// host's, so the clock stops for it and starts again with the wait added back;
// only the wait that happened is charged this way.
type RedirectDeadline interface {
	Pause()
	Resume(waited time.Duration)
}

// WithRedirectDeadline attaches the caller's chain deadline to ctx.
func WithRedirectDeadline(ctx context.Context, deadline RedirectDeadline) context.Context {
	if deadline == nil {
		return ctx
	}
	return context.WithValue(ctx, redirectDeadlineKey{}, deadline)
}

func waitRedirectBackoff(req *http.Request, via []*http.Request) error {
	if req == nil || req.URL == nil {
		return nil
	}
	wait, _ := req.Context().Value(redirectBackoffWaitKey{}).(func(context.Context, string) error)
	if wait == nil {
		return nil
	}
	if len(via) > 0 && via[len(via)-1] != nil && via[len(via)-1].URL != nil {
		if normalizeHost(via[len(via)-1].URL) == normalizeHost(req.URL) {
			return nil
		}
	}
	return wait(req.Context(), req.URL.String())
}

func makeCheckRedirectFunc(redirectType RedirectFlow, maxRedirects int) checkRedirectFunc {
	policy := makeCheckRedirectPolicyFunc(redirectType, maxRedirects)
	return func(req *http.Request, via []*http.Request) error {
		if err := policy(req, via); err != nil {
			return err
		}
		// The host's backoff comes first, in the order request.rateLimitTake
		// uses: a slot taken while the hop still waits for its host's backoff
		// would be spent before the hop is admitted, and another request could
		// take the next one and go out beside it.
		if err := waitRedirectBackoff(req, via); err != nil {
			return err
		}
		return waitRedirectRateLimit(req)
	}
}

// stopRetryOnHeldRedirect keeps a resend from being made for a request whose
// redirect the client could not resolve. That response is already held for the
// caller, so the resend cannot change the outcome: without this the payload goes
// out again, the backoff before it is spent, and a duration matcher reads the
// time the retries took rather than the exchange that produced the response.
func stopRetryOnHeldRedirect(policy retryablehttp.CheckRetry) retryablehttp.CheckRetry {
	return func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		if HasRedirectFallback(ctx) {
			return false, nil
		}
		return policy(ctx, resp, err)
	}
}

// isUsableRedirectTarget reports whether the next hop of a redirect can be
// requested at all. A Location that resolves to a URL with no host, or with a
// scheme the client cannot speak, is a hop that would fail in the transport,
// and failing there drops the response that carried the redirect.
func isUsableRedirectTarget(target *url.URL) bool {
	if target == nil || target.Hostname() == "" {
		return false
	}
	return target.Scheme == "http" || target.Scheme == "https"
}

func makeCheckRedirectPolicyFunc(redirectType RedirectFlow, maxRedirects int) checkRedirectFunc {
	return func(req *http.Request, via []*http.Request) error {
		// The redirect is reported as the response it is rather than followed:
		// the 3xx, with its Location header, still reaches matchers and
		// extractors, instead of the exchange failing with an error that carries
		// no response at all (#9203).
		if !isUsableRedirectTarget(req.URL) {
			return http.ErrUseLastResponse
		}
		switch redirectType {
		case DontFollowRedirect:
			return http.ErrUseLastResponse
		case FollowSameHostRedirect:
			var newHost = normalizeHost(req.URL)
			var oldHost string
			if via[0].Host != "" {
				oldHost = normalizeHost(&url.URL{Scheme: via[0].URL.Scheme, Host: via[0].Host})
			} else {
				oldHost = normalizeHost(via[0].URL)
			}
			if newHost != oldHost {
				return http.ErrUseLastResponse
			}
			return checkMaxRedirects(req, via, maxRedirects)
		case FollowAllRedirect:
			return checkMaxRedirects(req, via, maxRedirects)
		case FollowSameHostSameSchemeRedirect:
			if err := makeCheckRedirectPolicyFunc(FollowSameHostRedirect, maxRedirects)(req, via); err != nil {
				return err
			}
			return makeCheckRedirectPolicyFunc(FollowSameSchemeRedirect, maxRedirects)(req, via)
		case FollowSameSchemeRedirect:
			previousScheme := via[len(via)-1].URL.Scheme
			if req.URL.Scheme != previousScheme {
				return http.ErrUseLastResponse
			}
			return checkMaxRedirects(req, via, maxRedirects)
		}
		return nil
	}
}

// normalizeHost strips default ports (80 for http, 443 for https) from
// the URL host so that "example.com:80" and "example.com" compare equal.
// Host names are case-insensitive, so the result is lowercase: a redirect
// to "EXAMPLE.com" stays on the same host.
func normalizeHost(u *url.URL) string {
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return normalizeHostName(u.Host)
	}
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		if strings.Contains(host, ":") {
			return "[" + normalizeHostName(host) + "]"
		}
		return normalizeHostName(host)
	}
	return net.JoinHostPort(normalizeHostName(host), port)
}

// normalizeHostName canonicalizes a host for comparison. DNS names compare
// in their IDNA ASCII (punycode) form: Unicode lowercasing alone never
// matches the punycode spelling of the same name and can conflate distinct
// names. An IPv6 zone identifier is case-sensitive - "eth0" and "ETH0" are
// different interfaces - so it keeps its case. RFC 6874 writes the zone
// separator as "%25", but url.Parse has already decoded it to a bare '%' by
// the time u.Host is read, so the split happens on '%'.
func normalizeHostName(host string) string {
	if i := strings.IndexByte(host, '%'); i >= 0 && strings.Contains(host, ":") {
		return normalizeHostName(host[:i]) + host[i:]
	}
	lower := strings.ToLower(host)
	if ascii, err := idna.ToASCII(lower); err == nil {
		return ascii
	}
	return lower
}

func checkMaxRedirects(req *http.Request, via []*http.Request, maxRedirects int) error {
	if maxRedirects == 0 {
		if len(via) > defaultMaxRedirects {
			return http.ErrUseLastResponse
		}
		return nil
	}

	if len(via) > maxRedirects {
		return http.ErrUseLastResponse
	}

	// NOTE(dwisiswant0): rebuild request URL. See #5900.
	if u := req.URL.String(); !isURLEncoded(u) {
		parsed, err := urlutil.Parse(u)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRebuildURL, err)
		}

		// The parser reads a single-label host such as "intranet" as a scheme,
		// so the rebuilt URL has no host and the hop could not be requested.
		// Keeping the original URL is what lets that redirect be followed.
		if parsed.Host != "" || req.URL.Host == "" {
			req.URL = parsed.URL
		}
	}

	return nil
}

// isURLEncoded is an helper function to check if the URL is already encoded
//
// NOTE(dwisiswant0): shall we move this under `projectdiscovery/utils/urlutil`?
func isURLEncoded(s string) bool {
	decoded, err := url.QueryUnescape(s)
	if err != nil {
		// If decoding fails, it may indicate a malformed URL/invalid encoding.
		return false
	}

	return decoded != s
}

// GetHTTPToHTTPSPortTracker gets or creates the HTTP-to-HTTPS port tracker
func GetHTTPToHTTPSPortTracker(options *types.Options) *HTTPToHTTPSPortTracker {
	dialers := protocolstate.GetDialersWithId(options.ExecutionId)
	if dialers == nil {
		return nil
	}

	dialers.Lock()
	if dialers.HTTPToHTTPSPortTracker == nil {
		dialers.HTTPToHTTPSPortTracker = NewHTTPToHTTPSPortTracker()
	}
	trackerAny := dialers.HTTPToHTTPSPortTracker
	dialers.Unlock()

	tracker, ok := trackerAny.(*HTTPToHTTPSPortTracker)
	if !ok || tracker == nil {
		return nil
	}

	return tracker
}

// RecordHTTPToHTTPSPortMismatch records that a host:port requires HTTPS
func RecordHTTPToHTTPSPortMismatch(options *types.Options, hostname string) {
	if hostname == "" {
		return
	}

	tracker := GetHTTPToHTTPSPortTracker(options)
	if tracker == nil {
		return
	}

	tracker.RecordHTTPToHTTPSPort(hostname)
}

// NewTLSConfig returns the TLS configuration HTTP requests to scan targets use,
// honoring -sni and client certificates.
func NewTLSConfig(options *types.Options) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		Renegotiation: tls.RenegotiateOnceAsClient,
		// Scan targets present untrusted certificates, so they are not checked
		// unless -verify-tls asks for it. With a proxy, net/http makes the TLS
		// handshake itself with this configuration, past the transport's
		// DialTLSContext.
		InsecureSkipVerify: !options.VerifyTLS, // codeql[go/disabled-certificate-check]
		// Keep the scan client's existing minimum so older targets still connect.
		MinVersion:         tls.VersionTLS10, // codeql[go/insecure-tls]
		ClientSessionCache: sharedTLSSessionCache,
	}

	if options.SNI != "" {
		tlsConfig.ServerName = options.SNI
	}

	tlsConfig, err := utils.AddConfiguredClientCertToRequest(tlsConfig, options)
	if err != nil {
		return nil, errors.Wrap(err, "could not create client certificate")
	}
	return tlsConfig, nil
}

func isValidOptionalPort(port string) bool {
	if port == "" {
		return true
	}
	_, err := strconv.ParseUint(port, 10, 16)
	return err == nil
}

func stripIPv6Zone(host string) (string, bool) {
	i := strings.IndexByte(host, '%')
	if i == -1 {
		return host, true
	}
	prefix, zone := host[:i], host[i+1:]
	if zone == "" || !strings.Contains(prefix, ":") || net.ParseIP(prefix) == nil {
		return host, false
	}
	for j := 0; j < len(zone); j++ {
		c := zone[j]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '.', c == '_', c == '-', c == '~':
		default:
			return host, false
		}
	}
	return prefix, true
}

// isLegacyNumericIPv4 reports whether s (ignoring a single trailing dot) is a
// 1-to-4 component decimal, octal, or hexadecimal numeric IPv4 form accepted
// by legacy inet_aton/getaddrinfo resolvers (e.g. 0x7f000001, 0x7f.1, 127.1).
func isLegacyNumericIPv4(s string) bool {
	trimmed := strings.TrimSuffix(s, ".")
	parts := strings.Split(trimmed, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if len(p) > 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') {
			for i := 2; i < len(p); i++ {
				c := p[i]
				switch {
				case '0' <= c && c <= '9', 'a' <= c && c <= 'f', 'A' <= c && c <= 'F':
				default:
					return false
				}
			}
			continue
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func isValidDNSName(s string) bool {
	l := len(s)
	if l == 0 || s == "." || l > 254 || (l == 254 && s[l-1] != '.') || isLegacyNumericIPv4(s) {
		return false
	}
	last := byte('.')
	nonNumeric := false
	partlen := 0
	for i := 0; i < l; i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_':
			nonNumeric = true
			partlen++
		case '0' <= c && c <= '9':
			partlen++
		case c == '-':
			if last == '.' {
				return false
			}
			partlen++
			nonNumeric = true
		case c == '.':
			if last == '.' || last == '-' || partlen == 0 || partlen > 63 {
				return false
			}
			partlen = 0
		default:
			return false
		}
		last = c
	}
	if last == '-' || partlen > 63 {
		return false
	}
	return nonNumeric
}

// parsePolicyHost extracts and validates a host from an HTTP authority or dial
// address before any network-policy DNS lookup, rejecting malformed values
// (such as percent-encoded paths or slashes) independently of the OS resolver.
func parsePolicyHost(hostport string) (string, bool) {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return "", false
	}
	if net.ParseIP(h) != nil {
		return h, true
	}
	if strings.HasPrefix(h, "[") {
		if strings.HasSuffix(h, "]") {
			inner := h[1 : len(h)-1]
			ip, ok := stripIPv6Zone(inner)
			if ok && strings.Contains(ip, ":") && net.ParseIP(ip) != nil {
				return ip, true
			}
			return "", false
		}
		sh, port, err := net.SplitHostPort(h)
		if err != nil || !isValidOptionalPort(port) {
			return "", false
		}
		ip, ok := stripIPv6Zone(sh)
		if ok && strings.Contains(ip, ":") && net.ParseIP(ip) != nil {
			return ip, true
		}
		return "", false
	}
	if strings.Contains(h, "%") {
		if ip, ok := stripIPv6Zone(h); ok && ip != h {
			return ip, true
		}
		return "", false
	}
	if strings.Contains(h, ":") {
		sh, port, err := net.SplitHostPort(h)
		if err != nil || !isValidOptionalPort(port) {
			return "", false
		}
		h = sh
	}
	if h == "" {
		return "", false
	}
	if net.ParseIP(h) != nil {
		return h, true
	}
	needsIDNA := false
	for i := 0; i < len(h); i++ {
		if h[i] >= 0x80 {
			needsIDNA = true
			break
		}
	}
	if !needsIDNA && strings.Contains(strings.ToLower(h), "xn--") {
		needsIDNA = true
	}
	if !needsIDNA {
		if !isValidDNSName(h) {
			return "", false
		}
		return strings.ToLower(h), true
	}
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil || !isValidDNSName(ascii) {
		return "", false
	}
	return ascii, true
}

func checkHTTPProxyHostAllowed(executionID, rawAuthority string) (string, error) {
	host, ok := parsePolicyHost(rawAuthority)
	if !ok {
		return "", errkit.FromError(protocolstate.ErrHostDenied.Msgf(rawAuthority)).SetKind(errkit.ErrKindNetworkPermanent)
	}
	if protocolstate.GetDialersWithId(executionID) == nil || !protocolstate.IsHostAllowed(executionID, host) {
		return "", errkit.FromError(protocolstate.ErrHostDenied.Msgf(host)).SetKind(errkit.ErrKindNetworkPermanent)
	}
	return host, nil
}

func checkHTTPProxyRequestAllowed(executionID string, req *http.Request) error {
	if req == nil || req.URL == nil {
		return nil
	}
	urlHost, err := checkHTTPProxyHostAllowed(executionID, req.URL.Host)
	if err != nil {
		return err
	}
	// For plain HTTP proxy requests, net/http serializes req.Host (when set)
	// into the absolute-form request target sent to the proxy; HTTPS CONNECT
	// always targets req.URL.Host.
	if strings.EqualFold(req.URL.Scheme, "http") && req.URL.Opaque == "" {
		if reqHost := strings.TrimSpace(req.Host); reqHost != "" {
			host, ok := parsePolicyHost(reqHost)
			if !ok {
				return errkit.FromError(protocolstate.ErrHostDenied.Msgf(reqHost)).SetKind(errkit.ErrKindNetworkPermanent)
			}
			if !strings.EqualFold(host, urlHost) && !protocolstate.IsHostAllowed(executionID, host) {
				return errkit.FromError(protocolstate.ErrHostDenied.Msgf(host)).SetKind(errkit.ErrKindNetworkPermanent)
			}
		}
	}
	return nil
}

// dialVerifiedTLS connects with dial (the fastdialer: its resolver and its
// network policy, or a SOCKS proxy), then makes the TLS handshake with
// crypto/tls, verifying the certificate chain against the system roots and the
// host name. The name is the request's @tls-sni, else -sni, else the dialed
// host. The handshake gets handshakeTimeout, as the fastdialer's own TLS dial
// does. It never falls back to another TLS stack: a certificate that does not
// verify is a refused connection.
func dialVerifiedTLS(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), network, addr string, base *tls.Config, handshakeTimeout time.Duration) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	config := base.Clone()
	if sni, ok := ctx.Value(fastdialer.SniName).(string); ok && sni != "" {
		config.ServerName = sni
	}
	if config.ServerName == "" {
		config.ServerName = host
	}
	return handshakeVerified(ctx, dial, network, addr, config, handshakeTimeout)
}

// dialVerifiedProxyTLS is dialVerifiedTLS for the connection to an https
// proxy: the certificate is checked against the proxy's own host name and
// roots, nil for the system roots. Nothing of the target's configuration
// applies: its -sni, @tls-sni, client certificates and -client-ca are left to
// the tunneled handshake.
func dialVerifiedProxyTLS(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), network, addr string, roots *x509.CertPool, handshakeTimeout time.Duration) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{
		ServerName: host,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	}
	return handshakeVerified(ctx, dial, network, addr, config, handshakeTimeout)
}

// httpsProxyAddr returns the host:port net/http dials for an https:// proxy,
// or "" when proxyURL is not one.
func httpsProxyAddr(proxyURL string) string {
	if proxyURL == "" {
		return ""
	}
	parsed, err := url.Parse(proxyURL)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" {
		return ""
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(parsed.Hostname(), port)
}

// handshakeVerified dials addr and makes a verifying TLS handshake with
// config, bounded by handshakeTimeout.
func handshakeVerified(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), network, addr string, config *tls.Config, handshakeTimeout time.Duration) (net.Conn, error) {
	conn, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	config.InsecureSkipVerify = false
	handshakeCtx := ctx
	if handshakeTimeout > 0 {
		var cancel context.CancelFunc
		handshakeCtx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	tlsConn := tls.Client(conn, config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = conn.Close()
		return nil, errors.Wrap(err, "could not verify tls certificate")
	}
	return tlsConn, nil
}
