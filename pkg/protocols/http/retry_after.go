package http

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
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

// sendWithRetryAfter sends a request through send and, when the host answers a
// rate-limit status that names a Retry-After, waits what it asked for and sends
// it again, up to the configured retry budget. It only does so for a request
// that asked for it: -retries defaults to 1, so resending by default would send
// every request to a rate-limiting host twice and hand the template the second
// answer instead of the one it matched before.
//
// send is called once per attempt and builds the request it sends, so a payload
// goes out whole every time rather than the tail a refused attempt left unread.
//
// Each refused attempt is reported to the per-host governor under key, the same
// key the caller waited on, so the host still earns the delay and the resend
// does not hide the overload from the rest of the scan. The last return value
// reports that the response handed back was one of those refused attempts, so
// the caller does not report the same answer to the governor a second time.
func (request *Request) sendWithRetryAfter(ctx context.Context, key string, send func() (*http.Response, error)) (*http.Response, error, bool) {
	resp, err := send()
	if err != nil || !request.RetryAfter {
		return resp, err, false
	}
	budget := 0
	if request.options != nil && request.options.Options != nil {
		budget = request.options.Options.Retries
	}
	for range budget {
		wait, ok := resendAfter(resp)
		if !ok {
			return resp, nil, false
		}
		request.observeHostBackoff(key, resp, nil)
		gologger.Verbose().Msgf("[%s] the host asked to wait %s before this request is sent again\n", request.options.TemplateID, wait)
		drainAndClose(resp)
		// The host said when it will take the request again. The governor holds
		// the resend for the delay this answer earned, but that delay is capped by
		// -host-backoff-max, so admission alone can let the resend out before the
		// host said it would accept it. The not-before time is therefore checked
		// again after admission, and only the part of it still in the future is
		// waited: a governor that already held longer than the Retry-After is not
		// waited on twice.
		notBefore := time.Now().Add(wait)
		if !request.hostBackoffOn() && !waitFor(ctx, wait) {
			// The scan is stopping. Report the answer the host gave rather
			// than an error the template would read as a failed request. The
			// body was drained above, and a drained body reads back as an
			// error, so hand back an empty one: only the status reaches the
			// template either way.
			resp.Body = io.NopCloser(strings.NewReader(""))
			return resp, nil, true
		}
		// The resend is another request to the host, so it takes its place in
		// the pacing the host has already earned and in the configured rate
		// limit, instead of jumping ahead of the requests queued behind it.
		if err := request.rateLimitTake(ctx, key); err != nil {
			resp.Body = io.NopCloser(strings.NewReader(""))
			return resp, nil, true
		}
		if !waitFor(ctx, time.Until(notBefore)) {
			resp.Body = io.NopCloser(strings.NewReader(""))
			return resp, nil, true
		}
		resp, err = send()
		if err != nil {
			return resp, err, false
		}
	}
	return resp, nil, false
}

// hostBackoffOn reports whether a per-host governor is configured, which is
// what makes an explicit Retry-After wait redundant.
func (request *Request) hostBackoffOn() bool {
	return request.options != nil && request.options.HostBackoff != nil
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
