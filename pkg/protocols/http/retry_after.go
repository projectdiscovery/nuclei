package http

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/retryablehttp-go"
)

// maxRetryAfterResend bounds the wait a server can ask for with Retry-After and
// still have the same request sent again. The retry loop of the HTTP client is
// bounded by the request timeout, so a longer ask would abandon the request
// instead of returning the answer the server sent, which is worse than the
// rate-limit response itself. A host that asks for longer is paced by the
// per-host backoff governor, which the interim response still feeds.
const maxRetryAfterResend = 10 * time.Second

// resendAfter reports whether resp asks the client to come back later, and how
// long it asked for. Only a 429 or a 503 that names a Retry-After counts: the
// header is the server saying the request itself is fine and should be sent
// again, while the same status without it is the answer the template asked for.
// A wait that does not fit the request timeout, or a zero wait that cannot be
// told apart from a missing one, is not an ask to resend.
func resendAfter(resp *http.Response) (time.Duration, bool) {
	if resp == nil {
		return 0, false
	}
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	wait := hostbackoff.RetryAfter(resp.Header.Get("Retry-After"))
	if wait <= 0 || wait > maxRetryAfterResend {
		return 0, false
	}
	return wait, true
}

// sendWithRetryAfter sends req and, when the host answers a rate-limit status
// that names a Retry-After, waits what it asked for and sends the same request
// again, up to the configured retry budget. Without this the rate-limit answer
// is the template's only view of the host: the scan slows down for the next
// request but the one that was refused is never asked again.
//
// Each refused attempt is reported to the per-host governor under key, the same
// key the caller waited on, so the host still earns the delay and the resend
// does not hide the overload from the rest of the scan. The body is rewound
// from GetBody before a resend, so a request with a payload sends its payload
// again rather than the tail the refused attempt left unread.
func (request *Request) sendWithRetryAfter(ctx context.Context, client *retryablehttp.Client, req *retryablehttp.Request, key string) (*http.Response, error) {
	resp, err := client.Do(req)
	if err != nil {
		return resp, err
	}
	budget := 0
	if request.options != nil && request.options.Options != nil {
		budget = request.options.Options.Retries
	}
	for sent := 0; sent < budget; sent++ {
		wait, ok := resendAfter(resp)
		if !ok {
			return resp, nil
		}
		request.observeHostBackoff(key, resp, nil)
		gologger.Verbose().Msgf("[%s] %s asked to wait %s before %s is sent again\n", request.options.TemplateID, req.URL, wait, req.Method)
		drainAndClose(resp)
		if !waitFor(ctx, wait) {
			// The scan is stopping. Report the answer the host gave rather
			// than an error the template would read as a failed request; its
			// body was drained above, so only the status reaches the template.
			return resp, nil
		}
		// The resend is another request to the host, so it takes its place in
		// the pacing the host has already earned instead of jumping ahead of
		// the requests queued behind it.
		if err := request.waitHostBackoff(ctx, key); err != nil {
			return resp, nil
		}
		rewindRequestBody(req)
		resp, err = client.Do(req)
		if err != nil {
			return resp, err
		}
	}
	return resp, nil
}

// waitFor sleeps for d and reports whether the wait finished. A cancelled
// context ends the wait early so a stop is not held up by a long Retry-After.
func waitFor(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// drainAndClose consumes a bounded amount of a response the scan is discarding
// so the connection can be reused, then closes it.
func drainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drainReqSize))
	_ = resp.Body.Close()
}
