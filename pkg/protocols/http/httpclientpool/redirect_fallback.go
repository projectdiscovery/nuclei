package httpclientpool

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
)

// maxRedirectFallbackBody bounds the body kept from a redirect the client cannot
// resolve. A redirect body is a short page or none at all, and the status and
// headers are what a scan reads from it.
const maxRedirectFallbackBody = 1 << 20

// RedirectFallback holds the response that carried a redirect the client could
// not resolve. net/http parses the Location itself, before any redirect policy
// runs, and on a parse failure it returns an error with no response: without
// this the 3xx is lost, no matcher sees it, and the host is charged an error for
// a page it did serve (#9203).
type RedirectFallback struct {
	mu   sync.Mutex
	resp *http.Response
}

type redirectFallbackKey struct{}

// WithRedirectFallback returns a context that collects a redirect the client
// cannot resolve. A request without one keeps the client's own behaviour.
func WithRedirectFallback(ctx context.Context) context.Context {
	if _, ok := ctx.Value(redirectFallbackKey{}).(*RedirectFallback); ok {
		return ctx
	}
	return context.WithValue(ctx, redirectFallbackKey{}, &RedirectFallback{})
}

// HasRedirectFallback reports whether a redirect the client could not resolve is
// held for this request. A retry cannot change that: the Location will not parse
// on the next attempt either, and the wait before it would be charged to the
// exchange whose response the caller already has.
func HasRedirectFallback(ctx context.Context) bool {
	fallback, ok := ctx.Value(redirectFallbackKey{}).(*RedirectFallback)
	if !ok {
		return false
	}
	fallback.mu.Lock()
	defer fallback.mu.Unlock()

	return fallback.resp != nil
}

// TakeRedirectFallback returns the collected response and clears it, so a resend
// of the same request does not report the previous attempt's redirect.
func TakeRedirectFallback(ctx context.Context) *http.Response {
	fallback, ok := ctx.Value(redirectFallbackKey{}).(*RedirectFallback)
	if !ok {
		return nil
	}
	fallback.mu.Lock()
	defer fallback.mu.Unlock()

	resp := fallback.resp
	fallback.resp = nil
	return resp
}

// redirectStatusFollowed reports whether net/http follows this status: the
// client only fails on a Location it cannot parse for these.
func redirectStatusFollowed(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// captureUnresolvableRedirect keeps the 3xx whose Location the client will fail
// to parse, and leaves every other response exactly as it is: a Location the
// client can resolve still goes to the redirect policy, which decides it as
// before. It returns the response unchanged in every case, so the exchange the
// client sees is the one it saw before.
func captureUnresolvableRedirect(req *http.Request, resp *http.Response) *http.Response {
	if resp == nil {
		return resp
	}
	// only the codes net/http follows are exchanges the client is about to fail
	// on: 300, 304 and 305 are returned to the caller as they are
	if !redirectStatusFollowed(resp.StatusCode) || resp.Header.Get("Location") == "" {
		return resp
	}
	// The client parses the Location before it calls the redirect policy. A
	// Location it cannot parse is the exchange it is about to fail, so keep the
	// response the server sent.
	if _, parseErr := resp.Location(); parseErr == nil {
		return resp
	}
	fallback, _ := req.Context().Value(redirectFallbackKey{}).(*RedirectFallback)
	if fallback == nil {
		return resp
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRedirectFallbackBody+1))
	if closeErr := resp.Body.Close(); closeErr != nil {
		_ = closeErr
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	// the status and the headers are the answer here, the body is not: a body
	// over the cap or cut by a read error is kept up to what arrived, so the
	// host is not charged an error for a 3xx it served
	if len(body) > maxRedirectFallbackBody {
		body = body[:maxRedirectFallbackBody]
	}
	kept := *resp
	kept.Body = io.NopCloser(bytes.NewReader(body))
	fallback.mu.Lock()
	fallback.resp = &kept
	fallback.mu.Unlock()

	return resp
}
