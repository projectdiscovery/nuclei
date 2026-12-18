package dnsclientpool

import (
	"strconv"
	"strings"
	"sync"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryabledns"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

var (
	clientPool *mapsutil.SyncLockMap[string, *Client]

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

func cachedClient(resolvers []string, proxy string) (*Client, error) {
	m.Lock()
	defer m.Unlock()
	if clientPool == nil {
		clientPool = mapsutil.NewSyncLockMap[string, *Client]()
	}
	key := appendProxyKey(strings.Join(resolvers, ","), proxy)
	if client, ok := clientPool.Get(key); ok {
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
	_ = clientPool.Set(key, client)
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

// Hash returns the hash of the configuration to allow client pooling
func (c *Configuration) Hash() string {
	builder := &strings.Builder{}
	builder.WriteString("r")
	builder.WriteString(strconv.Itoa(c.Retries))
	builder.WriteString("l")
	builder.WriteString(strings.Join(c.Resolvers, ""))
	builder.WriteString("p")
	builder.WriteString(c.Proxy)
	hash := builder.String()
	return hash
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
	hash := appendProxyKey(configuration.Hash()+"|"+strings.Join(resolvers, ","), proxy)
	if client, ok := clientPool.Get(hash); ok {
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
	_ = clientPool.Set(hash, client)

	return client, nil
}
