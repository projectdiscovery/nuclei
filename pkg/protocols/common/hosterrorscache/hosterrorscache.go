package hosterrorscache

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/projectdiscovery/gcache"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/nucleierr"
	"github.com/projectdiscovery/utils/errkit"
	"golang.org/x/net/idna"
)

// CacheInterface defines the signature of the hosterrorscache so that
// users of Nuclei as embedded lib may implement their own cache
type CacheInterface interface {
	SetVerbose(verbose bool)                                                  // log verbosely
	Close()                                                                   // close the cache
	Check(protoType string, ctx *contextargs.Context) bool                    // return true if the host should be skipped
	Remove(ctx *contextargs.Context)                                          // remove a host from the cache
	MarkFailed(protoType string, ctx *contextargs.Context, err error)         // record a failure (and cause) for the host
	MarkFailedOrRemove(protoType string, ctx *contextargs.Context, err error) // record a failure (and cause) for the host or remove it
	IsPermanentErr(ctx *contextargs.Context, err error) bool                  // return true if the error is permanent for the host
}

var (
	_ CacheInterface = (*Cache)(nil)
)

// Cache is a cache for host based errors. It allows skipping
// certain hosts based on an error threshold.
//
// It uses an LRU cache internally for skipping unresponsive hosts
// that remain so for a duration.
type Cache struct {
	MaxHostError    int
	verbose         bool
	maxHostsCount   int
	failedTargets   gcache.Cache[string, *cacheItem]
	failedTargetsMu sync.RWMutex
	TrackError      []string
	closed          atomic.Bool
}

type cacheItem struct {
	sync.Once
	errors         atomic.Int32
	isPermanentErr bool
	cause          error // optional cause
	mu             sync.Mutex
}

const DefaultMaxHostsCount = 10000

// New returns a new host max errors cache
func New(maxHostError, maxHostsCount int, trackError []string) *Cache {
	return &Cache{
		MaxHostError:  maxHostError,
		maxHostsCount: maxHostsCount,
		TrackError:    trackError,
	}
}

func (c *Cache) getFailedTargets(create bool) gcache.Cache[string, *cacheItem] {
	c.failedTargetsMu.RLock()
	cache := c.failedTargets
	c.failedTargetsMu.RUnlock()
	if cache != nil || !create || c.closed.Load() {
		return cache
	}

	c.failedTargetsMu.Lock()
	defer c.failedTargetsMu.Unlock()
	if c.failedTargets == nil && !c.closed.Load() {
		c.failedTargets = gcache.New[string, *cacheItem](c.maxHostsCount).ARC().Build()
	}
	return c.failedTargets
}

// SetVerbose sets the cache to log at verbose level
func (c *Cache) SetVerbose(verbose bool) {
	c.verbose = verbose
}

// Close closes the host errors cache
func (c *Cache) Close() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	c.failedTargetsMu.Lock()
	cache := c.failedTargets
	c.failedTargets = nil
	c.failedTargetsMu.Unlock()
	if cache != nil && config.DefaultConfig.IsDebugArgEnabled(config.DebugArgHostErrorStats) {
		items := cache.GetALL(false)
		for k, val := range items {
			gologger.Info().Label("MaxHostErrorStats").Msgf("Host: %s, Errors: %d", k, val.errors.Load())
		}
	}
	// The cache owns no background resource. Purge rebuilds an empty ARC with
	// the original capacity, which allocates several megabytes immediately
	// before callers discard a closed cache. Releasing the reference lets the
	// garbage collector reclaim both entries and storage without replacement.
}

// NormalizeCacheValue processes the input value and returns a normalized cache
// value. It is the bucket one host's errors are counted in, and a full bucket
// drops that host for the rest of the scan, so it keeps the trailing dot the
// shared per-host normalizer folds away: a fully qualified name is resolved
// without the search domains, so with system-resolvers and a search domain the
// two spellings can be different endpoints. A throttle can share a bucket with
// the other spelling, a permanent skip cannot.
func (c *Cache) NormalizeCacheValue(value string) string {
	return hostratelimit.NormalizeHostPortExact(value)
}

// ErrUnresponsiveHost reports that a request was not sent because the
// address it goes to was found unresponsive. Its message is the error the
// engine writes for a target it skips for the same reason.
var ErrUnresponsiveHost = errors.New("host was skipped as it was found unresponsive")

// Check returns true if a host should be skipped as it has been
// unresponsive for a certain number of times.
//
// The value can be many formats -
//   - URL: https?:// type
//   - Host:port type
//   - host type
func (c *Cache) Check(protoType string, ctx *contextargs.Context) bool {
	failedTargets := c.getFailedTargets(false)
	if failedTargets == nil {
		return false
	}
	finalValue := c.GetKeyFromContext(ctx, nil)

	cache, err := failedTargets.GetIFPresent(finalValue)
	if err != nil {
		return false
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if cache.isPermanentErr {
		cache.Do(func() {
			gologger.Info().Msgf("Skipped %s from target list as found unresponsive permanently: %s", finalValue, cache.cause)
		})
		return true
	}

	if cache.errors.Load() >= int32(c.MaxHostError) {
		cache.Do(func() {
			gologger.Info().Msgf("Skipped %s from target list as found unresponsive %d times", finalValue, cache.errors.Load())
		})
		return true
	}

	return false
}

// Remove removes a host from the cache
func (c *Cache) Remove(ctx *contextargs.Context) {
	failedTargets := c.getFailedTargets(false)
	if failedTargets == nil {
		return
	}
	key := c.GetKeyFromContext(ctx, nil)
	_ = failedTargets.Remove(key) // remove even the cache is not present
}

// MarkFailed marks a host as failed previously
//
// Deprecated: Use MarkFailedOrRemove instead.
func (c *Cache) MarkFailed(protoType string, ctx *contextargs.Context, err error) {
	if err == nil {
		return
	}

	c.MarkFailedOrRemove(protoType, ctx, err)
}

// MarkFailedOrRemove marks a host as failed previously or removes it
func (c *Cache) MarkFailedOrRemove(protoType string, ctx *contextargs.Context, err error) {
	// A failure that occurs because the caller's context was cancelled or hit its
	// deadline is not the host's fault (e.g. the parent scan was cancelled). Such
	// errors classify as temporary/deadline and would otherwise be counted, so
	// ignore them. A nil error (success) still resets the host below.
	if err != nil && ctx != nil && ctx.Context() != nil && ctx.Context().Err() != nil {
		return
	}

	failure := c.classify(protoType, err)
	if err != nil && failure == notCounted {
		return
	}

	if err == nil {
		// Remove the host from cache
		//
		// NOTE(dwisiswant0): The decision was made to completely remove the
		// cached entry for the host instead of simply decrementing the error
		// count (using `(atomic.Int32).Swap` to update the value to `N-1`).
		// This approach was chosen because the error handling logic operates
		// concurrently, and decrementing the count could lead to UB (unexpected
		// behavior) even when the error is `nil`.
		//
		// To clarify, consider the following scenario where the error
		// encountered does NOT belong to the permanent network error category
		// (`errkit.ErrKindNetworkPermanent`):
		//
		// 1. Iteration 1: A timeout error occurs, and the error count for the
		//    host is incremented.
		// 2. Iteration 2: Another timeout error is encountered, leading to
		//    another increment in the host's error count.
		// 3. Iteration 3: A third timeout error happens, which increments the
		//    error count further. At this point, the host is flagged as
		//    unresponsive.
		// 4. Iteration 4: The host becomes reachable (no error or a transient
		//    issue resolved). Instead of performing a no-op and leaving the
		//    host in the cache, the host entry is removed entirely to reset its
		//    state.
		// 5. Iteration 5: A subsequent timeout error occurs after the host was
		//    removed and re-added to the cache. The error count is reset and
		//    starts from 1 again.
		//
		// This removal strategy ensures the cache is updated dynamically to
		// reflect the current state of the host without persisting stale or
		// irrelevant error counts that could interfere with future error
		// handling and tracking logic.
		c.Remove(ctx)

		return
	}

	cacheKey := c.GetKeyFromContext(ctx, err)
	failedTargets := c.getFailedTargets(true)
	if failedTargets == nil {
		return
	}
	cache, cacheErr := failedTargets.GetIFPresent(cacheKey)
	if errors.Is(cacheErr, gcache.KeyNotFoundError) {
		cache = &cacheItem{errors: atomic.Int32{}}
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if failure == permanent {
		cache.isPermanentErr = true
	}

	cache.cause = err
	cache.errors.Add(1)

	_ = failedTargets.Set(cacheKey, cache)
}

// IsPermanentErr returns true if the error is permanent for the host.
func (c *Cache) IsPermanentErr(ctx *contextargs.Context, err error) bool {
	if err == nil {
		return false
	}

	if c.classify("http", err) == permanent {
		return true
	}

	failedTargets := c.getFailedTargets(false)
	if failedTargets == nil {
		return false
	}
	cacheKey := c.GetKeyFromContext(ctx, err)
	cache, cacheErr := failedTargets.GetIFPresent(cacheKey)
	if cacheErr != nil {
		return false
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	return cache.isPermanentErr
}

// GetKeyFromContext returns the key for the cache from the context
func (c *Cache) GetKeyFromContext(ctx *contextargs.Context, err error) string {
	// Note:
	// ideally any changes made to remote addr in template like {{Hostname}}:81 etc
	// should be reflected in contextargs but it is not yet reflected in some cases
	// and needs refactor of ScanContext + ContextArgs to achieve that
	// i.e why we use real address from error if present
	var address string

	// 1. the address carried inside the error (if the transport sets it)
	if err != nil {
		if v := errkit.GetAttrValue(err, "address"); v.Any() != nil {
			address = v.String()
		}
		if address == "" {
			if _, host, port, ok := parseURLErrorTarget(err); ok {
				address = net.JoinHostPort(host, port)
			}
		}
	}

	if address == "" {
		address = ctx.MetaInput.Address()
	} else if ctx != nil && ctx.MetaInput != nil && ctx.MetaInput.CustomIP != "" {
		address = pinnedAddress(ctx.MetaInput, address)
	}

	finalValue := c.NormalizeCacheValue(address)
	return finalValue
}

// TargetContextForError returns a context whose target matches the endpoint
// carried by err (the "address" attribute if set, otherwise a wrapped
// *url.Error) when it points to a different address than ctx. This keeps
// custom CacheInterface implementations that read ctx.MetaInput.Address()
// directly from attributing redirect dial failures to the original target.
func TargetContextForError(ctx *contextargs.Context, err error) *contextargs.Context {
	if err == nil || ctx == nil || ctx.MetaInput == nil {
		return ctx
	}

	scheme, host, port, ok := resolveErrorTarget(err)
	if !ok {
		return ctx
	}

	return targetContextForEndpoint(ctx, scheme, host, port)
}

// TargetContextForURL returns a context whose target matches rawURL when it
// points to a different HTTP/HTTPS endpoint than ctx.
func TargetContextForURL(ctx *contextargs.Context, rawURL string) *contextargs.Context {
	if ctx == nil || ctx.MetaInput == nil || rawURL == "" {
		return ctx
	}

	scheme, host, port, ok := parseHTTPURLTarget(rawURL)
	if !ok {
		return ctx
	}

	return targetContextForEndpoint(ctx, scheme, host, port)
}

func targetContextForEndpoint(ctx *contextargs.Context, scheme, host, port string) *contextargs.Context {
	addr := net.JoinHostPort(host, port)
	sameHost := strings.EqualFold(asciiHost(host), asciiHost(ctx.MetaInput.Hostname()))
	if ctx.MetaInput.CustomIP != "" && sameHost {
		addr = net.JoinHostPort(ctx.MetaInput.CustomIP, port)
	}
	if addr == ctx.MetaInput.Address() {
		return ctx
	}

	meta := contextargs.NewMetaInput()
	meta.Input = scheme + "://" + net.JoinHostPort(host, port)
	if sameHost {
		meta.CustomIP = ctx.MetaInput.CustomIP
	}
	return contextargs.NewWithMetaInput(ctx.Context(), meta)
}

// resolveErrorTarget extracts the authoritative endpoint from err, giving the
// transport's "address" attribute precedence over any wrapped *url.Error.
func resolveErrorTarget(err error) (scheme, host, port string, ok bool) {
	if v := errkit.GetAttrValue(err, "address"); v.Any() != nil {
		if addr := v.String(); addr != "" {
			if h, p, splitErr := net.SplitHostPort(addr); splitErr == nil && h != "" && p != "" {
				s := "http"
				if p == "443" {
					s = "https"
				}
				return s, h, p, true
			}
		}
	}

	return parseURLErrorTarget(err)
}

// parseURLErrorTarget extracts scheme, hostname, and port from a wrapped
// *url.Error when it identifies an HTTP/HTTPS endpoint.
func parseURLErrorTarget(err error) (scheme, host, port string, ok bool) {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) || urlErr.URL == "" {
		return "", "", "", false
	}

	return parseHTTPURLTarget(urlErr.URL)
}

func parseHTTPURLTarget(rawURL string) (scheme, host, port string, ok bool) {
	parsed, parseErr := url.Parse(rawURL)
	if parseErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", "", "", false
	}

	host = parsed.Hostname()
	if host == "" {
		return "", "", "", false
	}

	port = parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	return parsed.Scheme, host, port, true
}

// pinnedAddress maps the address of a failed dial to a pinned target, which
// fastdialer reports with the hostname in ASCII form, to the pinned ip that
// Check keys the target by. Addresses of other hosts are returned as is.
func pinnedAddress(input *contextargs.MetaInput, address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil || !strings.EqualFold(asciiHost(host), asciiHost(input.Hostname())) {
		return address
	}
	return net.JoinHostPort(input.CustomIP, port)
}

// asciiHost returns the ASCII form of an internationalized hostname.
func asciiHost(host string) string {
	if ascii, err := idna.ToASCII(host); err == nil {
		return ascii
	}
	return host
}

var reCheckError = regexp.MustCompile(`(no address found for host|could not resolve host|connection refused|connection reset by peer|could not connect to any address found for host|timeout awaiting response headers|i/o timeout)`)

// failure is what one error says about a host.
type failure uint8

const (
	// notCounted errors say nothing about the host: the scan was stopped, a
	// template's own logic failed, or the scanning machine ran out of a
	// resource.
	notCounted failure = iota
	// counted errors are the host failing to answer this time: a timeout, a
	// reset or a dropped connection. MaxHostError of them in a row, with no
	// answer in between, skip the host.
	counted
	// permanent errors mean the host can't be reached at all, such as a
	// refused connection or a name that doesn't resolve. One skips the host.
	permanent
)

// reLocalResource matches failures of the scanning machine rather than the
// target: no file descriptors, no local ports, no socket buffers. They happen
// when a scan opens more connections than the machine allows, and say
// nothing about the host they were meant for.
var reLocalResource = regexp.MustCompile(`too many open files|(can't|cannot) assign requested address|no buffer space available`)

// reUnreachable matches the dial failures that really mean the address can't
// be reached: the port refused the connection, or there is no route to it.
// Windows words them as "actively refused it" and "attempted to an
// unreachable host" or "network".
var reUnreachable = regexp.MustCompile(`connection refused|no route to host|network is unreachable|host is unreachable|actively refused|unreachable (host|network)`)

// reReset matches a reset connection, in the Unix and the Windows wording.
var reReset = regexp.MustCompile(`connection reset by peer|forcibly closed by the remote host`)

// reDropped matches a connection the host accepted and closed without
// answering. net/http reports it as a bare EOF (over TLS too, where the close
// arrives as a clean close_notify), a broken pipe, or a closed or broken
// transport.
var reDropped = regexp.MustCompile(`(^|: )(unexpected )?EOF$|broken pipe|server closed connection|transport connection broken`)

// localResourceErrnos are the local resource failures as errno values, for
// errors that keep their type.
var localResourceErrnos = []error{syscall.EMFILE, syscall.ENFILE, syscall.EADDRNOTAVAIL, syscall.ENOBUFS}

// isLocalResource reports whether err is the scanning machine running out of
// a resource.
func isLocalResource(err error) bool {
	for _, errno := range localResourceErrnos {
		if errors.Is(err, errno) {
			return true
		}
	}
	return reLocalResource.MatchString(err.Error())
}

// classify returns what err says about the host it came from.
func (c *Cache) classify(protoType string, err error) failure {
	if err == nil || protoType != "http" {
		return notCounted
	}
	// Checked first: fastdialer wraps any failure of the first dial to an
	// address as a permanent "port closed or filtered" error, including one
	// that only means this machine was out of file descriptors.
	if isLocalResource(err) || errors.Is(err, context.Canceled) {
		return notCounted
	}
	msg := err.Error()
	switch errkit.GetErrorKind(err, nucleierr.ErrTemplateLogic) {
	case nucleierr.ErrTemplateLogic, errkit.ErrKindDeadline:
		// a template's own failure, or a deadline nuclei set, not the host
		return notCounted
	case errkit.ErrKindNetworkPermanent:
		// fastdialer's "port closed or filtered" covers every first-dial
		// failure, a timeout included. Only a refusal or a missing route
		// says the port is closed; anything else is the host not answering
		// this time.
		if strings.Contains(msg, "port closed or filtered") && !reUnreachable.MatchString(msg) {
			return counted
		}
		return permanent
	case errkit.ErrKindNetworkTemporary:
		// a single temporary error (timeout, i/o reset) is transient, but a host
		// that produces them on every request with no success in between is
		// unresponsive. Count it; MarkFailedOrRemove resets the host on the next
		// successful response, so only consecutive failures reach MaxHostError.
		return counted
	}

	cause := errkit.FromError(err).Cause().Error()
	if rawhttpCause, ok := strings.CutPrefix(cause, "ReadStatusLine:"); ok {
		// An unsafe request can be malformed on purpose, and a server closes
		// the connection on bytes it can't parse. That says nothing about
		// the host, so a reset or a close after a raw request isn't counted.
		if reReset.MatchString(rawhttpCause) || reDropped.MatchString(strings.TrimSpace(rawhttpCause)) {
			return notCounted
		}
		// the rest of a rawhttp cause is the error itself
		if i := strings.LastIndex(cause, ":"); i >= 0 && i < len(cause)-1 {
			cause = cause[i+1:]
		}
	}
	for _, track := range c.TrackError {
		if strings.Contains(cause, track) {
			return counted
		}
	}
	if strings.Contains(msg, "server closed idle connection") {
		// a keep-alive race on a connection the host already answered on
		return notCounted
	}
	if reDropped.MatchString(cause) || reDropped.MatchString(msg) || errors.Is(err, io.ErrUnexpectedEOF) {
		return counted
	}
	if reCheckError.MatchString(cause) || reReset.MatchString(cause) {
		return counted
	}
	return notCounted
}
