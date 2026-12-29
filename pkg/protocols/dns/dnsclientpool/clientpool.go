package dnsclientpool

import (
	"container/list"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryabledns"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

var (
	clientPool *clientCache

	normalClient *Client
	m            sync.Mutex
)

// defaultResolvers contains the list of resolvers known to be trusted.
var defaultResolvers = []string{
	"1.1.1.1:53", // Cloudflare
	"1.0.0.1:53", // Cloudflare
	"8.8.8.8:53", // Google
	"8.8.4.4:53", // Google
}

// maxPooledClients bounds the number of clients kept for distinct resolver
// configurations. A template whose resolvers are template expressions asks for
// one client per distinct value, so the cache needs a ceiling. Dropping a client
// only drops the cache's reference: every compiled request keeps its own
// *Client, and a retryabledns client holds no sockets unless connection pooling
// is turned on, which nuclei does not do.
const maxPooledClients = 64

// clientCache holds the clients of the distinct resolver configurations, most
// recently used first, and drops the least recently used one at the ceiling.
type clientCache struct {
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List
}

type cacheEntry struct {
	key    string
	client *Client
}

func newClientCache() *clientCache {
	return &clientCache{
		entries: make(map[string]*list.Element),
		order:   list.New(),
	}
}

// get returns the client of the key and marks it as the most recently used one.
func (c *clientCache) get(key string) (*Client, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(element)
	entry, ok := element.Value.(*cacheEntry)
	if !ok {
		return nil, false
	}
	return entry.client, true
}

// set stores the client of the key, dropping the least recently used one once
// the cache holds more than maxPooledClients of them.
func (c *clientCache) set(key string, client *Client) {
	c.mu.Lock()
	if element, ok := c.entries[key]; ok {
		if entry, ok := element.Value.(*cacheEntry); ok {
			entry.client = client
		}
		c.order.MoveToFront(element)
		c.mu.Unlock()
		return
	}
	c.entries[key] = c.order.PushFront(&cacheEntry{key: key, client: client})
	for c.order.Len() > maxPooledClients {
		victim := c.order.Back()
		if victim == nil {
			break
		}
		c.order.Remove(victim)
		if entry, ok := victim.Value.(*cacheEntry); ok {
			delete(c.entries, entry.key)
		}
	}
	c.mu.Unlock()
}

// size returns the number of cached clients.
func (c *clientCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// startAtFirstResolver rotates the deduplicated resolver list right by one,
// because retryabledns increments its counter before reading the list and
// would otherwise start at the second resolver.
func startAtFirstResolver(resolvers []string) []string {
	if len(resolvers) < 2 {
		return resolvers
	}
	resolvers = sliceutil.Dedupe(resolvers)
	if len(resolvers) < 2 {
		return resolvers
	}
	rotated := make([]string, len(resolvers))
	rotated[0] = resolvers[len(resolvers)-1]
	copy(rotated[1:], resolvers[:len(resolvers)-1])
	return rotated
}

// Init initializes the client pool implementation.
// Each resolver list gets its own client, so a later scan is not stuck with the first scan's resolvers.
func Init(options *types.Options) error {
	client, err := cachedClient(resolversFor(options), proxyFor(options, nil), scanTimeout(options))
	if err != nil {
		return errors.Wrap(err, "could not create dns client")
	}
	m.Lock()
	normalClient = client
	m.Unlock()
	return nil
}

func resolversFor(options *types.Options) []string {
	if options != nil && len(options.InternalResolversList) > 0 {
		return options.InternalResolversList
	}
	return defaultResolvers
}

// proxyFor returns the effective SOCKS proxy for a DNS client, preferring the
// operator's scan-level AliveSocksProxy over per-configuration Proxy.
func proxyFor(options *types.Options, configuration *Configuration) string {
	if options != nil && options.AliveSocksProxy != "" {
		return options.AliveSocksProxy
	}
	if configuration != nil {
		return configuration.Proxy
	}
	return ""
}

// appendProxyKey unambiguously frames the effective proxy into a pool key so
// proxied and direct clients (or distinct proxies) never collide.
func appendProxyKey(key, proxy string) string {
	if proxy == "" {
		return key
	}
	return key + "\x00p=" + strconv.Itoa(len(proxy)) + ":" + proxy
}

// cache returns the client cache of the process, creating it on first use.
func cache() *clientCache {
	m.Lock()
	defer m.Unlock()
	if clientPool == nil {
		clientPool = newClientCache()
	}
	return clientPool
}

func cachedClient(resolvers []string, proxy string, timeout time.Duration) (*Client, error) {
	pool := cache()
	key := appendProxyKey(strings.Join(resolvers, ","), proxy) + "|t=" + strconv.FormatInt(int64(timeout), 10)
	if client, ok := pool.get(key); ok {
		return client, nil
	}
	dnsClient, err := retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: startAtFirstResolver(resolvers),
		MaxRetries:    1,
		Timeout:       timeout,
		Proxy:         proxy,
	})
	if err != nil {
		return nil, err
	}
	client := &Client{Client: dnsClient}
	pool.set(key, client)
	return client, nil
}

// Configuration contains the custom configuration options for a client
type Configuration struct {
	// Retries contains the retries for the dns client
	Retries int
	// Resolvers contains the specific per request resolvers
	Resolvers []string
	// Proxy contains the proxy to use for the dns client
	Proxy string
	// Timeout bounds a single query. Zero uses the client default, which is
	// what every query used before the scan timeout was carried here.
	Timeout time.Duration
}

// scanTimeout is the scan's -timeout expressed as a client timeout. It goes
// through effectiveTimeout so the cap below lives in one place.
func scanTimeout(options *types.Options) time.Duration {
	configuration := &Configuration{}
	if options != nil && options.Timeout > 0 {
		configuration.Timeout = time.Duration(options.Timeout) * time.Second
	}
	return configuration.effectiveTimeout()
}

// effectiveTimeout returns the timeout to build the client with. A scan's
// -timeout can shorten a query, but it must not lengthen it: the flag defaults
// to 10s and the SDK to 5s, so the scan timeout is never 0 on those paths and
// every query would wait longer than the client default it had before.
func (c *Configuration) effectiveTimeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return min(c.Timeout, retryabledns.DefaultOptions.Timeout)
	}
	return retryabledns.DefaultOptions.Timeout
}

// Hash returns the hash of the configuration to allow client pooling
func (c *Configuration) Hash() string {
	builder := &strings.Builder{}
	builder.WriteString("r")
	builder.WriteString(strconv.Itoa(c.Retries))
	builder.WriteString("l")
	builder.WriteString(strings.Join(c.Resolvers, ""))
	builder.WriteString("p")
	builder.WriteString(c.Proxy)
	// two scans that wait different amounts must not share a client
	builder.WriteString("t")
	builder.WriteString(strconv.FormatInt(int64(c.effectiveTimeout()), 10))
	hash := builder.String()
	return hash
}

// Get creates or gets a client for the protocol based on custom configuration
func Get(options *types.Options, configuration *Configuration) (*Client, error) {
	proxy := proxyFor(options, configuration)
	if (configuration.Retries <= 1) && len(configuration.Resolvers) == 0 {
		return cachedClient(resolversFor(options), proxy, configuration.effectiveTimeout())
	}
	if len(options.InternalResolversList) == 0 && hasPolicyResolver(configuration.Resolvers) {
		return getPolicyClient(options, configuration)
	}
	resolvers := defaultResolvers
	if len(options.InternalResolversList) > 0 {
		resolvers = options.InternalResolversList
	} else if len(configuration.Resolvers) > 0 {
		resolvers = configuration.Resolvers
	}
	// The resolvers and proxy that apply depend on scan options, so both are
	// part of the key: scans with different settings must not share a client.
	hash := appendProxyKey(configuration.Hash()+"|"+strings.Join(resolvers, ","), proxy)
	pool := cache()
	if client, ok := pool.get(hash); ok {
		return client, nil
	}

	dnsClient, err := retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: startAtFirstResolver(resolvers),
		MaxRetries:    max(configuration.Retries, 1),
		Timeout:       configuration.effectiveTimeout(),
		Proxy:         proxy,
	})
	if err != nil {
		return nil, errors.Wrap(err, "could not create dns client")
	}
	client := &Client{Client: dnsClient}
	pool.set(hash, client)

	return client, nil
}
