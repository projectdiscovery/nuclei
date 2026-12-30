package dnsclientpool

import (
	"container/list"
	"strconv"
	"strings"
	"sync"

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
	client, err := cachedClient(resolversFor(options), proxyFor(options, nil))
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

func cachedClient(resolvers []string, proxy string) (*Client, error) {
	pool := cache()
	key := appendProxyKey(resolverListKey(resolvers), proxy)
	if client, ok := pool.get(key); ok {
		return client, nil
	}
	dnsClient, err := retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: startAtFirstResolver(resolvers),
		MaxRetries:    1,
		Timeout:       retryabledns.DefaultOptions.Timeout,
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
}

func resolverListKey(resolvers []string) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(resolvers)))
	for _, r := range resolvers {
		b.WriteByte(',')
		b.WriteString(strconv.Itoa(len(r)))
		b.WriteByte(':')
		b.WriteString(r)
	}
	return b.String()
}

// Hash returns the hash of the configuration to allow client pooling
func (c *Configuration) Hash() string {
	builder := &strings.Builder{}
	builder.WriteString("r")
	builder.WriteString(strconv.Itoa(c.Retries))
	builder.WriteString("l")
	builder.WriteString(resolverListKey(c.Resolvers))
	builder.WriteString("p")
	builder.WriteString(strconv.Itoa(len(c.Proxy)))
	builder.WriteByte(':')
	builder.WriteString(c.Proxy)
	return builder.String()
}

// Get creates or gets a client for the protocol based on custom configuration
func Get(options *types.Options, configuration *Configuration) (*Client, error) {
	proxy := proxyFor(options, configuration)
	if (configuration.Retries <= 1) && len(configuration.Resolvers) == 0 {
		return cachedClient(resolversFor(options), proxy)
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
	hash := appendProxyKey(configuration.Hash()+"|"+resolverListKey(resolvers), proxy)
	pool := cache()
	if client, ok := pool.get(hash); ok {
		return client, nil
	}

	dnsClient, err := retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: startAtFirstResolver(resolvers),
		MaxRetries:    max(configuration.Retries, 1),
		Timeout:       retryabledns.DefaultOptions.Timeout,
		Proxy:         proxy,
	})
	if err != nil {
		return nil, errors.Wrap(err, "could not create dns client")
	}
	client := &Client{Client: dnsClient}
	pool.set(hash, client)

	return client, nil
}
