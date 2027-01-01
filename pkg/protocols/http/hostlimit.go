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

// holdsQueueSlot reports whether req waits on the queue scheduler's per-host
// limit. Race and pipelined requests don't: they must be in flight together,
// so the endpoint limiter stays their bound.
func (request *Request) holdsQueueSlot(req *generatedRequest) bool {
	return request.options != nil && request.options.QueueHostLimit != nil &&
		req != nil && req.original != nil && !req.original.Race && !req.original.Pipeline
}

// admitToEndpoint waits for room on the request's endpoint when adaptive
// concurrency is on. The wait ends with the worker that built the request, or
// with the request's own context when no worker did, and happens before the
// send timeout is applied so a queued request does not time out before it is
// sent. Race requests are exempt: they must leave together. Under the queue
// scheduler the per-host limit already holds the request, so no second
// limit applies.
func (request *Request) admitToEndpoint(req *generatedRequest) (*hostlimit.Ticket, error) {
	if request.options == nil || request.options.HostLimit == nil || request.holdsQueueSlot(req) || req == nil || req.request == nil || req.request.Request == nil {
		return nil, nil
	}
	if req.original != nil && req.original.Race {
		return nil, nil
	}
	ctx := req.request.Context()
	if req.waitCtx != nil {
		ctx = req.waitCtx
	}
	return request.options.HostLimit.Acquire(ctx, endpointKey(req.request.Request.URL))
}

// admitURLToEndpoint is admitToEndpoint for a request whose URL has not been
// parsed into a request object, such as an unsafe raw request. Race requests
// are exempt for the same reason.
func (request *Request) admitURLToEndpoint(ctx context.Context, req *generatedRequest, rawURL string) (*hostlimit.Ticket, error) {
	if request.options == nil || request.options.HostLimit == nil || request.holdsQueueSlot(req) {
		return nil, nil
	}
	if req != nil {
		if req.original != nil && req.original.Race {
			return nil, nil
		}
		// The worker that built the request ends the wait, as in admitToEndpoint.
		if req.waitCtx != nil {
			ctx = req.waitCtx
		}
	}
	if ctx == nil {
		return nil, nil
	}
	parsed, err := urlutil.ParseAbsoluteURL(rawURL, true)
	if err != nil {
		return nil, nil
	}
	return request.options.HostLimit.Acquire(ctx, endpointKey(parsed.URL))
}

// throttled reports whether resp is the answer the limiter reads as overload.
func throttled(resp *http.Response) bool {
	return resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable)
}

// releaseEndpoint returns the slot and tells the limiter how the request went.
// refused is set when an attempt was throttled, even if a resend after its
// Retry-After got another answer: the endpoint strained, and the time since
// admission includes the wait, so it is no latency sample.
func (request *Request) releaseEndpoint(ticket *hostlimit.Ticket, req *generatedRequest, resp *http.Response, err error, refused bool) {
	if ticket == nil {
		return
	}
	custom := request.hasCustomTimeout(req)
	o := hostlimit.Outcome{Latency: ticket.Since(), Answered: resp != nil}
	switch {
	case refused:
		o.Overload = true
	case err != nil:
		// A timeout the template asked for is not the endpoint struggling.
		o.Overload = !custom && hostlimit.IsOverload(err)
		// A refusal is counted only where the endpoint answered before, so a
		// host with this port closed is not paced like an overloaded one.
		o.Refused = !custom && hostlimit.IsRefused(err)
	case throttled(resp):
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
