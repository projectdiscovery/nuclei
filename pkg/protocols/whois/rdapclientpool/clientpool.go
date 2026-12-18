package rdapclientpool

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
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

// maxRDAPResponseSize bounds how much of one RDAP response is read. A real one is
// kilobytes: the full domain object of a large registrar is a few tens of KB. The
// number is the 10MB the websocket protocol allows a single message, so a remote
// server cannot decide how much memory a scan uses, whatever the rdap client does
// with the body.
const maxRDAPResponseSize = 10 << 20

// ErrResponseTooLarge reports a response that went past maxRDAPResponseSize. The
// body is refused rather than cut short: a truncated RDAP object would parse as if
// it were complete, and a recon tool that reports a partial object as whole is
// worse than one that reports the failure.
var ErrResponseTooLarge = stderrors.New("RDAP response exceeded the 10MB limit")

// boundedTransport refuses a response body past maxRDAPResponseSize.
type boundedTransport struct {
	base http.RoundTripper
	// tooLarge records the refusal, because rdap answers it with a generic "no
	// server responded" error and the reason would otherwise be lost.
	tooLarge error
}

func (t *boundedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(req)
	if err != nil || response == nil {
		return response, err
	}
	response.Body = &boundedBody{inner: response.Body, transport: t, remaining: maxRDAPResponseSize}
	return response, nil
}

// boundedBody reads at most remaining bytes and refuses the rest.
type boundedBody struct {
	inner     io.ReadCloser
	transport *boundedTransport
	remaining int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, b.probe()
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.inner.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// probe settles a body that used the whole budget. A chunked response of exactly
// maxRDAPResponseSize reports EOF only on the read after its last data chunk, so
// one more read tells a body that ends at the limit from one that goes past it,
// and a body of exactly the limit is not refused.
func (b *boundedBody) probe() error {
	var extra [1]byte
	for {
		n, err := b.inner.Read(extra[:])
		if n > 0 {
			return b.refuse()
		}
		if err != nil {
			if stderrors.Is(err, io.EOF) {
				return io.EOF
			}
			return err
		}
	}
}

func (b *boundedBody) Close() error { return b.inner.Close() }

func (b *boundedBody) refuse() error {
	b.transport.tooLarge = ErrResponseTooLarge
	return ErrResponseTooLarge
}

// ObjectDoesNotExist reports whether err is the server's answer that the object
// is not registered. openrdap keeps its own predicate unexported, so the error
// type is read here the way openrdap reads it: a 404 is a final answer, not a
// failed send, and neither retrying it nor asking another server changes it.
func ObjectDoesNotExist(err error) bool {
	var clientErr *rdap.ClientError
	return stderrors.As(err, &clientErr) && clientErr.Type == rdap.ObjectDoesNotExist
}

// AnswerIsFinal reports whether a resend would ask the same server the same
// question and get the same answer: a body the client refused, or a bootstrap
// that has no server for the query or does not serve its type.
func AnswerIsFinal(err error) bool {
	if stderrors.Is(err, ErrResponseTooLarge) {
		return true
	}
	var clientErr *rdap.ClientError
	if !stderrors.As(err, &clientErr) {
		return false
	}
	return clientErr.Type == rdap.BootstrapNoMatch || clientErr.Type == rdap.BootstrapNotSupported
}

// Do runs the RDAP query, answering it on the server the request names or, when
// it names none, on the servers the IANA bootstrap registry lists for the query.
//
// The query stops when ctx is cancelled or its deadline expires, whether it is
// waiting for the bootstrap registry or for the server, and it reports the
// context error so an ended scan is not counted as a failed request. A server
// that times out is a failed attempt: the remaining servers of the registry are
// still tried, each with the request's own timeout.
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
	if request.Server != nil {
		response, err := c.query(ctx, request.WithServer(request.Server.Clone()))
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
		response, err := c.query(ctx, request.WithServer(server.Clone()))
		if err == nil {
			return response, nil
		}
		lastErr = err
		// An ended scan is reported as itself even when the answer that arrived
		// was a 404: the scan did not get to use it.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return response, ctxErr
		}
		if ObjectDoesNotExist(err) {
			// the server answered: the object is not registered. openrdap stops
			// here too instead of asking the next server of the registry.
			return response, err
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

// query runs one RDAP request against the server the request names. Each send
// is bounded by the http timeout of the client.
func (c *Client) query(ctx context.Context, request *rdap.Request) (*rdap.Response, error) {
	if c.http.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.http.Timeout)
		defer cancel()
	}
	request = request.WithContext(ctx)

	// A client per query: rdap.Client keeps no connection state of its own, and
	// sharing one would share the per-query verbose callback it sets on the
	// bootstrap client.
	base := c.http.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	transport := &boundedTransport{base: base}
	client := &rdap.Client{
		HTTP: &http.Client{
			Transport:     transport,
			CheckRedirect: c.http.CheckRedirect,
			Timeout:       c.http.Timeout,
		},
		Verbose: c.verbose,
	}
	response, err := client.Do(request)
	if err != nil {
		// A 404 that arrived is the answer even when reading its body failed or
		// its body was refused for its size: the status decides, not the read.
		if answerIsNotFound(response) {
			return response, &rdap.ClientError{
				Type: rdap.ObjectDoesNotExist,
				Text: "RDAP server returned 404, object does not exist.",
			}
		}
		if transport.tooLarge != nil {
			// rdap reports a refused body as a server that did not answer, so
			// the reason is reported from the transport instead.
			return response, transport.tooLarge
		}
	}
	return response, err
}

// answerIsNotFound reports whether the last HTTP answer the response holds was a
// 404. openrdap keeps the response it received even when the body read failed,
// so the status is still there to read.
func answerIsNotFound(response *rdap.Response) bool {
	if response == nil || len(response.HTTP) == 0 {
		return false
	}
	last := response.HTTP[len(response.HTTP)-1]
	return last != nil && last.Response != nil && last.Response.StatusCode == http.StatusNotFound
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

	var bootstrapTransport *boundedTransport
	if c.bootstrap.HTTP != nil {
		if transport, ok := c.bootstrap.HTTP.Transport.(*boundedTransport); ok {
			bootstrapTransport = transport
			bootstrapTransport.tooLarge = nil
		}
	}
	answer, err := c.bootstrap.Lookup(question)
	if err != nil {
		if bootstrapTransport != nil && bootstrapTransport.tooLarge != nil {
			return nil, bootstrapTransport.tooLarge
		}
		return nil, err
	}
	if len(answer.URLs) == 0 {
		// A refresh refused for its size leaves the expired registry answering,
		// and one with no entry for the query answers with nothing rather than
		// an error. Reporting "no match" would name the wrong reason: the
		// registry could not be read.
		if bootstrapTransport != nil && bootstrapTransport.tooLarge != nil {
			return nil, bootstrapTransport.tooLarge
		}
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
	baseTransport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialers := protocolstate.GetDialersWithId(executionID)
			if dialers == nil || dialers.Fastdialer == nil {
				return nil, fmt.Errorf("dialers not initialized for %s", executionID)
			}
			return dialers.Fastdialer.Dial(ctx, network, address)
		},
	}
	httpClient := &http.Client{
		Transport: baseTransport,
		Timeout:   timeout,
	}

	client := &Client{
		http: httpClient,
		bootstrap: &bootstrap.Client{
			HTTP: &http.Client{
				Transport: &boundedTransport{base: baseTransport},
				Timeout:   timeout,
			},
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
