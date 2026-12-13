package rdapclientpool

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/openrdap/rdap"
	"github.com/openrdap/rdap/bootstrap"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// clients holds one client per execution, because each one dials with the
// network policy of its execution.
var clients = map[string]*Client{}
var m sync.Mutex

// Client is the whois client of one execution.
//
// A scan runs one template against many inputs at once, so Do is called from
// several goroutines. The queries run in parallel: each one gets an rdap client
// of its own, because that client keeps per-query state, the verbose callback it
// installs on the bootstrap client among it. The bootstrap client is shared
// because it caches the IANA registry files, and openrdap keeps its registry
// map without a lock, so it is only ever read or written while the bootstrap
// gate is held.
type Client struct {
	http *http.Client

	// bootstrapGate serialises access to the bootstrap client. It is a channel
	// rather than a mutex so that a query whose scan ends while it waits for a
	// download another query started returns instead of waiting for it.
	bootstrapGate chan struct{}
	gateOnce      sync.Once
	bootstrap     *bootstrap.Client

	verbose func(string)
}

// Do runs the RDAP query, answering it on the server the request names or, when
// it names none, on the servers the IANA bootstrap registry lists for the query.
//
// The query stops when ctx does, whether it is waiting for the bootstrap
// registry or for the server, and it reports the cancellation as ctx's error so
// a cancelled scan is not counted as a failed request.
func (c *Client) Do(ctx context.Context, request *rdap.Request) (*rdap.Response, error) {
	if request == nil {
		return nil, &rdap.ClientError{
			Type: rdap.InputError,
			Text: "nil request",
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request = request.WithContext(ctx)
	if request.Server != nil {
		response, err := c.query(request.WithServer(cloneServer(request.Server)))
		if err != nil {
			// rdap reports a cancelled request as a server that did not answer,
			// so the cancellation is read from the context.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return response, ctxErr
			}
		}
		return response, err
	}

	servers, err := c.servers(ctx, request)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, server := range servers {
		response, err := c.query(request.WithServer(cloneServer(server)))
		if err == nil {
			return response, nil
		}
		lastErr = err
		if ctxErr := ctx.Err(); ctxErr != nil {
			return response, ctxErr
		}
	}
	if lastErr == nil {
		lastErr = &rdap.ClientError{
			Type: rdap.NoWorkingServers,
			Text: "no RDAP servers found for the query",
		}
	}
	return nil, lastErr
}

// cloneServer returns a copy of the server url.
//
// rdap.Request.URL builds the request url by writing to the server it was
// given, and the queries of one scan share the server of the template, so each
// query gets a copy of its own.
func cloneServer(server *url.URL) *url.URL {
	if server == nil {
		return nil
	}
	cloned := *server
	return &cloned
}

// query runs one RDAP request against the server the request names.
func (c *Client) query(request *rdap.Request) (*rdap.Response, error) {
	// A client per query: rdap.Client keeps no connection state of its own, and
	// sharing one would share the per-query verbose callback it sets on the
	// bootstrap client.
	client := &rdap.Client{
		HTTP:    c.http,
		Verbose: c.verbose,
	}
	return client.Do(request)
}

// gate returns the bootstrap gate, creating it for a client built without one.
func (c *Client) gate() chan struct{} {
	c.gateOnce.Do(func() {
		if c.bootstrapGate == nil {
			c.bootstrapGate = make(chan struct{}, 1)
		}
	})
	return c.bootstrapGate
}

// servers returns the bootstrap servers that can answer the request. The
// bootstrap client is not safe for concurrent use and its registries are
// cached in memory, so the lookup is serialised while the queries that use
// its answer are not.
func (c *Client) servers(ctx context.Context, request *rdap.Request) ([]*url.URL, error) {
	registryType := bootstrapTypeFor(request)
	if registryType == nil {
		return nil, &rdap.ClientError{
			Type: rdap.BootstrapNotSupported,
			Text: fmt.Sprintf("cannot run query type '%s' without a server URL", request.Type),
		}
	}

	question := &bootstrap.Question{
		RegistryType: *registryType,
		Query:        request.Query,
	}
	question = question.WithContext(ctx)

	select {
	case c.gate() <- struct{}{}:
		defer func() { <-c.bootstrapGate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	answer, err := c.bootstrap.Lookup(question)
	if err != nil {
		return nil, err
	}
	if len(answer.URLs) == 0 {
		return nil, &rdap.ClientError{
			Type: rdap.BootstrapNoMatch,
			Text: fmt.Sprintf("no RDAP servers found for '%s'", request.Query),
		}
	}
	return answer.URLs, nil
}

// bootstrapTypeFor returns the IANA registry that lists the servers able to
// answer the request, or nil when the request type is not bootstrapped.
func bootstrapTypeFor(request *rdap.Request) *bootstrap.RegistryType {
	var registryType bootstrap.RegistryType
	switch request.Type {
	case rdap.DomainRequest:
		registryType = bootstrap.DNS
	case rdap.AutnumRequest:
		registryType = bootstrap.ASN
	case rdap.EntityRequest:
		registryType = bootstrap.ServiceProvider
	case rdap.IPRequest:
		if strings.Contains(request.Query, ":") {
			registryType = bootstrap.IPv6
		} else {
			registryType = bootstrap.IPv4
		}
	default:
		return nil
	}
	return &registryType
}

// Init initializes the client pool implementation
func Init(options *types.Options) error {
	_, err := Get(options, nil)
	return err
}

// newClient returns a client whose requests, bootstrap lookups and redirects
// all dial through the fastdialer of the execution, so every address it
// connects to is checked against the network policy.
func newClient(options *types.Options) *Client {
	executionID := options.ExecutionId
	timeout := options.GetTimeouts().HttpTimeout
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				dialers := protocolstate.GetDialersWithId(executionID)
				if dialers == nil || dialers.Fastdialer == nil {
					return nil, fmt.Errorf("dialers not initialized for %s", executionID)
				}
				return dialers.Fastdialer.Dial(ctx, network, address)
			},
			// one connection per host is enough for a bootstrap download, and
			// the queries keep the same reuse the plain transport gives them.
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     timeout,
		},
		Timeout: timeout,
	}

	client := &Client{
		http: httpClient,
		bootstrap: &bootstrap.Client{
			HTTP: httpClient,
		},
	}
	if options.Verbose || options.Debug || options.DebugRequests || options.DebugResponse {
		client.verbose = func(text string) {
			gologger.Debug().Msgf("rdap: %s", text)
		}
		client.bootstrap.Verbose = client.verbose
	}
	return client
}

// Configuration contains the custom configuration options for a client - placeholder
type Configuration struct{}

// Hash returns the hash of the configuration to allow client pooling - placeholder
func (c *Configuration) Hash() string {
	return ""
}

// Get creates or gets the client of the execution
func Get(options *types.Options, configuration *Configuration) (*Client, error) {
	m.Lock()
	defer m.Unlock()
	if client, ok := clients[options.ExecutionId]; ok {
		return client, nil
	}
	client := newClient(options)
	clients[options.ExecutionId] = client
	return client, nil
}

// Close drops the client of an execution.
func Close(executionID string) {
	m.Lock()
	client := clients[executionID]
	delete(clients, executionID)
	m.Unlock()
	if client != nil {
		client.http.CloseIdleConnections()
	}
}
