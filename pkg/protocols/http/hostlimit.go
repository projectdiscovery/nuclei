package http

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	urlutil "github.com/projectdiscovery/utils/url"
)

// admitToEndpoint waits for room on the request's endpoint when adaptive
// concurrency is on. The wait uses the request's own context, which carries the
// worker's cancellation, and happens before the send timeout is applied so a
// queued request does not time out before it is sent. Race requests are exempt:
// they must leave together.
func (request *Request) admitToEndpoint(req *generatedRequest) (*hostlimit.Ticket, error) {
	if request.options == nil || request.options.HostLimit == nil || req == nil || req.request == nil || req.request.Request == nil {
		return nil, nil
	}
	if req.original != nil && req.original.Race {
		return nil, nil
	}
	return request.options.HostLimit.Acquire(req.request.Context(), endpointKey(req.request.Request.URL))
}

// admitURLToEndpoint is admitToEndpoint for a request whose URL has not been
// parsed into a request object, such as an unsafe raw request. Race requests
// are exempt for the same reason.
func (request *Request) admitURLToEndpoint(ctx context.Context, rawURL string, race bool) (*hostlimit.Ticket, error) {
	if request.options == nil || request.options.HostLimit == nil || ctx == nil {
		return nil, nil
	}
	if race {
		return nil, nil
	}
	parsed, err := urlutil.ParseAbsoluteURL(rawURL, true)
	if err != nil {
		return nil, nil
	}
	return request.options.HostLimit.Acquire(ctx, endpointKey(parsed.URL))
}

// releaseEndpoint returns the slot and tells the limiter how the request went.
func (request *Request) releaseEndpoint(ticket *hostlimit.Ticket, req *generatedRequest, resp *http.Response, err error) {
	if ticket == nil {
		return
	}
	custom := request.hasCustomTimeout(req)
	o := hostlimit.Outcome{Latency: ticket.Since()}
	switch {
	case err != nil:
		// A timeout the template asked for is not the endpoint struggling.
		o.Overload = !custom && hostlimit.IsOverload(err)
	case resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable):
		o.Overload = true
	default:
		o.Sample = !custom
	}
	ticket.Release(o)
}

// hasCustomTimeout reports whether the template set its own timeout, which
// means its latency is slow by design and says nothing about the endpoint.
func (request *Request) hasCustomTimeout(req *generatedRequest) bool {
	if request.connConfiguration != nil && (request.connConfiguration.NoTimeout || request.connConfiguration.Connection != nil && request.connConfiguration.Connection.CustomMaxTimeout > 0) {
		return true
	}
	if req != nil && req.request != nil {
		if _, ok := req.request.Context().Value(httpclientpool.WithCustomTimeout{}).(httpclientpool.WithCustomTimeout); ok {
			return true
		}
	}
	return false
}

// endpointKey is host:port with the scheme's default port filled in.
func endpointKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https", "wss":
			port = "443"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}
