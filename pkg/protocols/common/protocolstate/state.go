package protocolstate

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/pkg/errors"
	"golang.org/x/net/idna"
	"golang.org/x/net/proxy"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpcache"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/expand"
	iputil "github.com/projectdiscovery/utils/ip"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

var (
	dialers *mapsutil.SyncLockMap[string, *Dialers]
	// dialerAttempts tracks, per execution id, the work that is using the shared
	// dialer and can outlive the request that started it.
	dialerAttempts sync.Map
)

func init() {
	dialers = mapsutil.NewSyncLockMap[string, *Dialers]()
}

func GetDialers(ctx context.Context) *Dialers {
	executionContext := GetExecutionContext(ctx)
	dialers, ok := dialers.Get(executionContext.ExecutionID)
	if !ok {
		return nil
	}
	return dialers
}

func GetDialersWithId(id string) *Dialers {
	dialers, ok := dialers.Get(id)
	if !ok {
		return nil
	}
	return dialers
}

func ShouldInit(id string) bool {
	dialer, ok := dialers.Get(id)
	if !ok {
		return true
	}
	return dialer == nil
}

// Init creates the Dialers instance based on user configuration
func Init(options *types.Options) error {
	if existingDialers := GetDialersWithId(options.ExecutionId); existingDialers != nil {
		// the network policy is baked into the fastdialer when it is created,
		// so rebuild the dialers when any input to that policy changed for this
		// execution id (the RestrictLocalNetworkAccess flag or the exclude
		// targets denylist).
		existingDialers.Lock()
		policyChanged := existingDialers.RestrictLocalNetworkAccess != options.RestrictLocalNetworkAccess ||
			!slices.Equal(existingDialers.ExcludeTargets, options.ExcludeTargets)
		existingDialers.Unlock()
		if policyChanged {
			waitForDialerAttempts(options.ExecutionId)
			if existingDialers.Fastdialer != nil {
				existingDialers.Fastdialer.Close()
			}
			if existingDialers.HTTPProxyTunnelFastdialer != nil {
				existingDialers.HTTPProxyTunnelFastdialer.Close()
			}
			dialers.Delete(options.ExecutionId)
			return initDialers(options)
		}

		// otherwise refresh the LFA / network-policy state derived from options
		// so a second Init call with different options is reflected.
		existingDialers.Lock()
		existingDialers.LocalFileAccessAllowed = options.AllowLocalFileAccess
		existingDialers.RestrictLocalNetworkAccess = options.RestrictLocalNetworkAccess
		existingDialers.ExcludeTargets = options.ExcludeTargets
		existingDialers.ExcludedTargets = buildExcludedTargets(options.ExcludeTargets)
		existingDialers.Unlock()
		SetLfaAllowed(options)
		return nil
	}

	return initDialers(options)
}

// initDialers is the internal implementation of Init
func initDialers(options *types.Options) error {
	opts := fastdialer.DefaultOptions
	opts.DialerTimeout = options.GetTimeouts().DialTimeout
	opts.OnDialResult = reportDialResult
	if options.DialerKeepAlive > 0 {
		opts.DialerKeepAlive = options.DialerKeepAlive
	}

	var expandedDenyList []string
	for _, excludeTarget := range options.ExcludeTargets {
		switch {
		case asn.IsASN(excludeTarget):
			// an exclusion that cannot be resolved leaves the deny list without
			// the ranges it was told to refuse, so the scan can reach them
			ips, err := expand.ASN(excludeTarget, nil)
			if err != nil {
				return errors.Wrapf(err, "could not resolve the excluded ASN %s", excludeTarget)
			}
			expandedDenyList = append(expandedDenyList, ips...)
		case iputil.IsIP(excludeTarget) || iputil.IsCIDR(excludeTarget):
			expandedDenyList = append(expandedDenyList, excludeTarget)
		default:
			expandedDenyList = append(expandedDenyList, excludeHostRules(excludeTarget)...)
		}
	}

	if options.RestrictLocalNetworkAccess {
		expandedDenyList = append(expandedDenyList, networkpolicy.DefaultIPv4DenylistRanges...)
		expandedDenyList = append(expandedDenyList, networkpolicy.DefaultIPv6DenylistRanges...)
		// the unspecified address connects to the local host
		expandedDenyList = append(expandedDenyList, "::/128")
	}
	expandedDenyList = append(expandedDenyList, mappedDenyRanges(expandedDenyList)...)
	npOptions := &networkpolicy.Options{
		DenyList: expandedDenyList,
	}
	opts.WithNetworkPolicyOptions = npOptions

	switch {
	case options.SourceIP != "" && options.Interface != "":
		isAssociated, err := isIpAssociatedWithInterface(options.SourceIP, options.Interface)
		if err != nil {
			return err
		}
		if isAssociated {
			opts.Dialer = &net.Dialer{
				LocalAddr: &net.TCPAddr{
					IP: net.ParseIP(options.SourceIP),
				},
			}
		} else {
			return fmt.Errorf("source ip (%s) is not associated with the interface (%s)", options.SourceIP, options.Interface)
		}
	case options.SourceIP != "":
		isAssociated, err := isIpAssociatedWithInterface(options.SourceIP, "any")
		if err != nil {
			return err
		}
		if isAssociated {
			opts.Dialer = &net.Dialer{
				LocalAddr: &net.TCPAddr{
					IP: net.ParseIP(options.SourceIP),
				},
			}
		} else {
			return fmt.Errorf("source ip (%s) is not associated with any network interface", options.SourceIP)
		}
	case options.Interface != "":
		ifadrr, err := interfaceAddress(options.Interface)
		if err != nil {
			return err
		}
		opts.Dialer = &net.Dialer{
			LocalAddr: &net.TCPAddr{
				IP: ifadrr,
			},
		}
	}
	if options.AliveSocksProxy != "" {
		proxyURL, err := url.Parse(options.AliveSocksProxy)
		if err != nil {
			return err
		}
		var forward *net.Dialer
		if opts.Dialer != nil {
			forward = opts.Dialer
		} else {
			forward = &net.Dialer{
				Timeout:   opts.DialerTimeout,
				KeepAlive: opts.DialerKeepAlive,
			}
		}
		dialer, err := proxy.FromURL(proxyURL, forward)
		if err != nil {
			return err
		}
		opts.ProxyDialer = &dialer
	}

	if options.SystemResolvers {
		opts.ResolversFile = true
		opts.EnableFallback = true
	}
	if len(options.InternalResolversList) > 0 {
		opts.BaseResolvers = options.InternalResolversList
	}

	opts.Deny = append(opts.Deny, expandedDenyList...)

	opts.WithDialerHistory = true
	opts.SNIName = options.SNI
	// this instance is used in javascript protocol libraries and
	// dial history is required to get dialed ip of a host
	opts.WithDialerHistory = true

	// fastdialer now by default fallbacks to ztls when there are tls related errors
	dialer, err := fastdialer.NewDialer(opts)
	if err != nil {
		return errors.Wrap(err, "could not create dialer")
	}

	// fail initialization if the network policy cannot be created rather than
	// continuing with no denylist.
	networkPolicy, err := networkpolicy.New(*npOptions)
	if err != nil {
		// close the already-created dialer to avoid leaking its resources.
		dialer.Close()
		return errors.Wrap(err, "could not create network policy")
	}

	// a separate dialer tunnels raw TCP/TLS protocols through an http proxy,
	// since the shared one is also used by the http client which already
	// speaks to the proxy itself
	var tunnelDialer *fastdialer.Dialer
	if options.AliveHttpProxy != "" {
		tunnelDialer, err = newHTTPProxyTunnelDialer(opts, options.AliveHttpProxy)
		if err != nil {
			dialer.Close()
			return errors.Wrap(err, "could not create http proxy tunnel dialer")
		}
	}

	// Per-host HTTP clients and transports are evicted after 90 seconds of
	// inactivity (checked lazily every 30 seconds). Evicted transports get
	// their idle connections closed immediately, so connections to
	// already-scanned hosts are cleaned up promptly.
	httpClientPool := NewHTTPPool(90*time.Second, 30*time.Second)

	dialersInstance := &Dialers{
		Fastdialer:                 dialer,
		HTTPProxyTunnelFastdialer:  tunnelDialer,
		NetworkPolicy:              networkPolicy,
		HTTPClientPool:             httpClientPool,
		HTTPDesyncHosts:            NewExpiringSet(time.Minute),
		LocalFileAccessAllowed:     options.AllowLocalFileAccess,
		RestrictLocalNetworkAccess: options.RestrictLocalNetworkAccess,
		ExcludeTargets:             options.ExcludeTargets,
		ExcludedTargets:            buildExcludedTargets(options.ExcludeTargets),
		SocksProxy:                 options.AliveSocksProxy != "",
		SNIName:                    options.SNI,
	}

	_ = dialers.Set(options.ExecutionId, dialersInstance)

	// The id has a dialer again, so the tracker that Close marked as closing is
	// dropped: an id that is initialized again starts from a clean tracker, and
	// its next Close waits for the attempts it counts. A registration that
	// arrives after Close and before this point is still refused.
	dialerAttempts.Delete(options.ExecutionId)

	// Set a custom dialer for the "nucleitcp" protocol.  This is just plain TCP, but it's registered
	// with a different name so that we do not clobber the "tcp" dialer in the event that nuclei is
	// being included as a package in another application.
	mysql.RegisterDialContext("nucleitcp", func(ctx context.Context, addr string) (net.Conn, error) {
		// Because we're not using the default TCP workflow, quietly add the default port
		// number if no port number was specified.
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr += ":3306"
		}

		var executionId string
		if val := ctx.Value("executionId"); val != nil {
			executionId = val.(string)
		}
		if !IsHostAllowed(executionId, addr) {
			return nil, ErrHostDenied.Msgf(addr)
		}
		dialer := GetDialersWithId(executionId)
		if dialer == nil {
			return nil, fmt.Errorf("dialers not initialized for %s", executionId)
		}
		return dialer.Fastdialer.Dial(ctx, "tcp", addr)
	})

	StartActiveMemGuardian(context.Background())

	SetLfaAllowed(options)

	return nil
}

// isIpAssociatedWithInterface checks if the given IP is associated with the given interface.
func isIpAssociatedWithInterface(sourceIP, interfaceName string) (bool, error) {
	addrs, err := interfaceAddresses(interfaceName)
	if err != nil {
		return false, err
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.IP.String() == sourceIP {
				return true, nil
			}
		}
	}
	return false, nil
}

// interfaceAddress returns the first IPv4 address of the given interface.
func interfaceAddress(interfaceName string) (net.IP, error) {
	addrs, err := interfaceAddresses(interfaceName)
	if err != nil {
		return nil, err
	}
	var address net.IP
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				address = ipnet.IP
				break
			}
		}
	}
	if address == nil {
		return nil, fmt.Errorf("no suitable address found for interface: `%s`", interfaceName)
	}
	return address, nil
}

// newHTTPProxyTunnelDialer returns a fastdialer with the same settings as
// opts that reaches every target through an http CONNECT proxy.
func newHTTPProxyTunnelDialer(opts fastdialer.Options, proxyURL string) (*fastdialer.Dialer, error) {
	var forward proxy.ContextDialer = opts.Dialer
	if opts.Dialer == nil {
		forward = &net.Dialer{
			Timeout:   opts.DialerTimeout,
			KeepAlive: opts.DialerKeepAlive,
		}
	}
	connectDialer, err := newHTTPConnectDialer(proxyURL, forward, opts.DialerTimeout)
	if err != nil {
		return nil, err
	}
	var proxyDialer proxy.Dialer = connectDialer
	opts.ProxyDialer = &proxyDialer
	return fastdialer.NewDialer(opts)
}

// interfaceAddresses returns all interface addresses.
func interfaceAddresses(interfaceName string) ([]net.Addr, error) {
	if interfaceName == "any" {
		return net.InterfaceAddrs()
	}
	ief, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to get interface: `%s`", interfaceName)
	}
	addrs, err := ief.Addrs()
	if err != nil {
		return nil, errors.Wrapf(err, "failed to get interface addresses for: `%s`", interfaceName)
	}
	return addrs, nil
}

// dialerAttemptTracker counts the uses of the shared dialer of one execution that
// can outlive the request that started them, and remembers when the dialer is
// closing so no attempt can register after the wait.
type dialerAttemptTracker struct {
	mu      sync.Mutex
	cond    *sync.Cond
	active  int
	closing bool
}

func newDialerAttemptTracker() *dialerAttemptTracker {
	tracker := &dialerAttemptTracker{}
	tracker.cond = sync.NewCond(&tracker.mu)
	return tracker
}

// TrackDialerAttempt registers a use of the shared dialer of executionId that can
// outlive the request that started it, and returns the function that ends it.
// Close waits for the tracked attempts before it closes the dialer, so work a
// cancelled request left behind cannot dial through a closed dialer.
//
// It reports false when the dialer of executionId is already closing. An attempt
// registered then would not be waited for, so the caller must not use the dialer.
// Registration and the start of the wait take the same lock, so an attempt is
// either counted or refused, never missed.
func TrackDialerAttempt(executionId string) (done func(), ok bool) {
	// An id with no open dialer has nothing for this attempt to use: its Close
	// has already returned, so counting the attempt here would let it slip past
	// the wait that ended and run on a closed dialer. Close removes the dialer
	// only after waitForDialerAttempts returns, so an attempt that registered
	// before it is still waited for.
	if _, present := dialers.Get(executionId); !present {
		return nil, false
	}
	value, created := dialerAttempts.LoadOrStore(executionId, newDialerAttemptTracker())
	tracker := value.(*dialerAttemptTracker)
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.closing {
		return nil, false
	}
	// The dialer can close between the check above and this registration: Close
	// deletes it, and the Close of another execution drops the tracker this id
	// kept, so the LoadOrStore above can hand back a fresh one. Checking again
	// under the lock Close takes before it marks the tracker closing means the
	// attempt is either counted before that wait starts, and so waited for, or
	// refused here, never counted on a dialer that is already gone.
	if _, present := dialers.Get(executionId); !present {
		if created {
			dialerAttempts.CompareAndDelete(executionId, value)
		}
		return nil, false
	}
	tracker.active++
	return func() {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		tracker.active--
		if tracker.active == 0 {
			tracker.cond.Broadcast()
		}
	}, true
}

// waitForDialerAttempts marks the tracker of executionId as closing and waits for
// the tracked attempts to end. The tracker is left in place, so a registration
// that arrives afterwards is refused instead of slipping past this wait.
func waitForDialerAttempts(executionId string) {
	forgetClosedDialerAttempts(executionId)
	value, _ := dialerAttempts.LoadOrStore(executionId, newDialerAttemptTracker())
	tracker := value.(*dialerAttemptTracker)
	tracker.mu.Lock()
	tracker.closing = true
	for tracker.active > 0 {
		tracker.cond.Wait()
	}
	tracker.mu.Unlock()
}

// forgetClosedDialerAttempts drops the trackers of executions other than keepId
// that are closed and have no attempt in flight. A closed tracker has to outlive
// its own Close, so a registration that arrives afterwards is refused instead of
// being accepted into a wait that already ended, but once another execution
// closes that one is finished. Keeping it would leave one entry per engine for
// the life of the process, which an SDK that creates engines in a loop never
// gets back.
func forgetClosedDialerAttempts(keepId string) {
	dialerAttempts.Range(func(key, value any) bool {
		id, ok := key.(string)
		if !ok || id == keepId {
			return true
		}
		tracker, ok := value.(*dialerAttemptTracker)
		if !ok {
			return true
		}
		// Only a tracker whose dialer is gone can be dropped. Close waits, then
		// closes and deletes the dialer, so a closing tracker whose dialer is
		// still open belongs to a Close that has not finished: dropping it would
		// let a registration build a fresh tracker and be counted against a wait
		// that already ended.
		if _, present := dialers.Get(id); present {
			return true
		}
		tracker.mu.Lock()
		idle := tracker.closing && tracker.active == 0
		tracker.mu.Unlock()
		// A tracker that is closing refuses registrations, so it cannot gain an
		// attempt between the check and the delete. CompareAndDelete keeps this
		// from dropping a tracker another Init has already replaced.
		if idle {
			dialerAttempts.CompareAndDelete(key, value)
		}
		return true
	})
}

// Close closes the global shared fastdialer
func Close(executionId string) {
	// An attempt a cancelled request left behind still uses the dialer, so it
	// ends before the dialer does.
	waitForDialerAttempts(executionId)

	dialersInstance, ok := dialers.Get(executionId)
	if !ok {
		return
	}

	if dialersInstance != nil {
		// Drop all cached HTTP clients/transports and close their idle
		// keep-alive connections to avoid lingering transport goroutines
		// after shutdown.
		dialersInstance.HTTPClientPool.Close()
		// Stop the per-host rate limit pool so its background limiters (one
		// goroutine each, up to the pool capacity) are released instead of
		// leaking on shutdown or engine recreate. Typed as any here to avoid
		// an import cycle with the httpclientpool package.
		if pool, ok := dialersInstance.PerHostRateLimitPool.(interface{ Close() }); ok && pool != nil {
			pool.Close()
		}
		dialersInstance.Fastdialer.Close()
		if dialersInstance.HTTPProxyTunnelFastdialer != nil {
			dialersInstance.HTTPProxyTunnelFastdialer.Close()
		}
	}

	dialers.Delete(executionId)

	if dialers.IsEmpty() {
		httpcache.Close()
		StopActiveMemGuardian()
	}
}

// mappedDenyRanges returns the IPv4-mapped IPv6 form (::ffff:a.b.c.d) of each
// IPv4 address and range in denyList. The network policy checks a mapped
// address such as [::ffff:127.0.0.1] only against IPv6 ranges, but the dialer
// connects to the IPv4 host, so without these forms it passes -eh and -lna.
func mappedDenyRanges(denyList []string) []string {
	var mapped []string
	for _, entry := range denyList {
		cidr := entry
		if !strings.Contains(cidr, "/") {
			cidr += "/32"
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil || ipNet.IP.To4() == nil || strings.Contains(entry, ":") {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		mapped = append(mapped, fmt.Sprintf("::ffff:%s/%d", ipNet.IP.To4(), 96+ones))
	}
	return mapped
}

// excludeHostRules turns an exclude entry into network policy deny rules.
// networkpolicy treats non-IP entries as unanchored regexes, so a plain
// "test.com" would also deny "latest.com". Plain hostnames match the host and
// its subdomains instead; entries with regex syntax are kept as given.
func excludeHostRules(target string) []string {
	if strings.ContainsAny(target, `\^$*+?()[]{}|`) {
		return []string{target}
	}

	host := strings.TrimSuffix(target, ".")
	hosts := []string{host}
	// the network DSL helpers only normalize plain rules, so add the IDNA form here
	if ascii, err := idna.ToASCII(strings.ToLower(host)); err == nil && !strings.EqualFold(ascii, host) {
		hosts = append(hosts, ascii)
	}

	rules := make([]string, 0, len(hosts))
	for _, h := range hosts {
		rules = append(rules, `(?i)(^|\.)`+regexp.QuoteMeta(h)+`\.?$`)
	}
	return rules
}
