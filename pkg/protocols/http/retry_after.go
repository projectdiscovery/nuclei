package http

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hoststop"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpcache"
	httpUtils "github.com/projectdiscovery/utils/http"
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
// A zero-second Retry-After is a valid ask to resend immediately. A wait that
// does not fit the request timeout is not an ask to resend.
func resendAfter(resp *http.Response) (time.Duration, bool) {
	if resp == nil {
		return 0, false
	}
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	wait, ok := hostbackoff.RetryAfterValue(resp.Header.Get("Retry-After"))
	if !ok || wait > maxRetryAfterResend {
		return 0, false
	}
	return wait, true
}

// retryBudget is the configured number of retries shared by inner transport
// retries and Retry-After resends.
func (request *Request) retryBudget() int {
	if request.options == nil || request.options.Options == nil {
		return 0
	}
	budget := request.options.Options.Retries
	if budget < 0 {
		budget = 0
	}
	return budget
}

// sendWithRetryAfter sends a request through send and, when the host answers a
// rate-limit status that names a Retry-After, waits what it asked for and sends
// it again, up to the configured retry budget. It only does so for a request
// that asked for it: -retries defaults to 1, so resending by default would send
// every request to a rate-limiting host twice and hand the template the second
// answer instead of the one it matched before.
//
// send is called once per attempt with the retries still available and builds
// the request it sends, so a payload goes out whole every time rather than the
// tail a refused attempt left unread. It returns the number of inner transport
// retries it used, which share the same budget as the resends.
//
// Each refused attempt is reported to the per-host governor under key, the same
// key the caller waited on, so the host still earns the delay and the resend
// does not hide the overload from the rest of the scan. A response served from
// the HTTP cache did not reach the origin, so it is not reported. The last
// return value reports that the response handed back was one of those refused
// attempts, so the caller does not report the same answer to the governor a
// second time.
func (request *Request) sendWithRetryAfter(ctx context.Context, key string, send func(retryBudget int) (*http.Response, int, error)) (*http.Response, error, bool) {
	resp, observed, _, err := request.sendWithRetryAfterBudget(ctx, key, request.retryBudget(), send)
	return resp, err, observed
}

// sendWithRetryAfterBudget is sendWithRetryAfter with the budget handed in, and
// it returns what is left of it. A caller that sends the same request again for
// another reason, as the https to http revert does, spends from one budget
// rather than starting a second one.
func (request *Request) sendWithRetryAfterBudget(ctx context.Context, key string, budget int, send func(retryBudget int) (*http.Response, int, error)) (*http.Response, bool, int, error) {
	// A raw request has no retryablehttp request, so nothing carries a send
	// deadline for it and its context may have none: without a bound the wait
	// outlasts the timeout the scan set for the request. The bound is the
	// effective HTTP timeout, and the caller's deadline when that comes first, so
	// the wait may not outlast either. The caller's cancellation still applies.
	if request.options != nil && request.options.Options != nil {
		if httpTimeout := request.options.Options.GetTimeouts().HttpTimeout; httpTimeout > 0 {
			timeoutDeadline := time.Now().Add(httpTimeout)
			if deadline, hasDeadline := ctx.Deadline(); !hasDeadline || timeoutDeadline.Before(deadline) {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, timeoutDeadline)
				defer cancel()
			}
		}
	}
	sentAt := time.Now()
	resp, used, err := send(budget)
	elapsed := time.Since(sentAt)
	remaining := max(budget-used, 0)
	for {
		if err != nil || !request.RetryAfter {
			return resp, false, remaining, err
		}
		wait, ok := resendAfter(resp)
		if !ok {
			return resp, false, remaining, nil
		}
		if remaining <= 0 {
			return resp, false, remaining, nil
		}
		// A resend that cannot finish within the request deadline is not an
		// ask to resend. Hand back the refused response intact so the caller
		// sees and reports it once.
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline && time.Until(deadline) <= wait {
			return resp, false, remaining, nil
		}
		// A refusal that matches a host stop rule is a block page, not an ask
		// to come back: it is handed back, and the caller stops the host on it.
		if request.refusalMatchesStopRule(resp, key, elapsed) {
			return resp, false, remaining, nil
		}
		observed := false
		if !httpcache.ServedFromCache(resp) {
			request.observeHostBackoff(key, resp, nil)
			observed = true
		}
		if request.options != nil {
			gologger.Verbose().Msgf("[%s] the host asked to wait %s before this request is sent again\n", request.options.TemplateID, wait)
		}
		// The wait the host asked for starts when the answer arrived, not after
		// its body is captured: a slow capture would otherwise eat into the ask
		// and push the resend past the request deadline. The governor holds the
		// resend for the delay this answer earned, but that delay is capped by
		// -host-backoff-max, so admission alone can let the resend out before the
		// host said it would accept it. The not-before time is the slot's
		// earliest start, so a governor capped below the Retry-After still holds
		// the resend for the full ask and later callers queue behind it.
		notBefore := time.Now().Add(wait)
		saved := drainPreservingBody(resp, request.retryAfterBodyLimit())
		var waitErr error
		if request.hostBackoffOn() {
			waitErr = request.options.HostBackoff.WaitUntil(ctx, hostratelimit.NormalizeHostPort(key), notBefore)
		} else if !waitFor(ctx, time.Until(notBefore)) {
			waitErr = ctx.Err()
			if waitErr == nil {
				waitErr = context.Canceled
			}
		}
		if waitErr == nil {
			waitErr = ctx.Err()
		}
		if waitErr != nil {
			// The scan is stopping. Report the answer the host gave rather
			// than an error the template would read as a failed request. The
			// body was drained above, so put back the bytes read from it so
			// the response is still readable.
			restoreRetryAfterBody(resp, saved)
			return resp, observed, remaining, nil
		}
		// The resend is another request to the host, so it takes its place in
		// the configured rate limit instead of jumping ahead of queued requests.
		if err := request.rateLimitToken(ctx, key); err != nil {
			restoreRetryAfterBody(resp, saved)
			return resp, observed, remaining, nil
		}
		// Another request may have stopped the host during the wait. The
		// answer it gave is handed back, as when the scan stops.
		if request.hostStopped(key) {
			restoreRetryAfterBody(resp, saved)
			return resp, observed, remaining, nil
		}
		remaining--
		sentAt = time.Now()
		resp, used, err = send(remaining)
		elapsed = time.Since(sentAt)
		if err != nil {
			return resp, false, remaining, err
		}
		remaining = max(remaining-max(used, 0), 0)
	}
}

// hostStopped reports whether a host stop rule stopped the address of key, the
// URL the request is sent to.
func (request *Request) hostStopped(key string) bool {
	if request.options == nil {
		return false
	}
	stopCache, ok := request.options.HostErrorsCache.(*hoststop.Cache)
	if !ok {
		return false
	}
	_, stopped := stopCache.Stopped(contextargs.NewWithInput(context.Background(), key))
	return stopped
}

// refusalMatchesStopRule reports whether a host stop rule matches resp, a
// refusal that asks for a resend, read as the caller would read it. elapsed is
// how long its attempt took, for rules on the duration. The body is put back
// afterwards, so resp can still be resent from or handed back.
func (request *Request) refusalMatchesStopRule(resp *http.Response, key string, elapsed time.Duration) bool {
	if request.options == nil {
		return false
	}
	stopCache, ok := request.options.HostErrorsCache.(*hoststop.Cache)
	if !ok {
		return false
	}
	limit := request.retryAfterBodyLimit()
	saved := drainPreservingBody(resp, limit)
	defer restoreRetryAfterBody(resp, saved)
	restoreRetryAfterBody(resp, saved)

	newResponseChain := httpUtils.NewResponseChain
	readsRaw := stopCache.Reads(rawParts...)
	if readsRaw {
		newResponseChain = httpUtils.NewResponseChainWithRaw
	}
	chain := newResponseChain(resp, limit)
	defer chain.Close()
	if err := chain.Fill(); err != nil {
		return false
	}
	event := request.responseToDSLMap(chain.Response(), key, key, "", chain.FullResponseString(), chain.BodyString(), chain.HeadersString(), elapsed, nil)
	if readsRaw {
		event["raw_body"] = chain.RawBodyString()
		event["raw_response"] = chain.RawFullResponseString()
	}
	return stopCache.Match(event, request.Match) != ""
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

// drainPreservingBody consumes a bounded amount of a response the scan is
// discarding so the connection can be reused, then closes it. It returns the
// bytes read so a cancelled wait can put back the prefix the template reads.
func drainPreservingBody(resp *http.Response, limit int64) refusedBody {
	if resp == nil || resp.Body == nil {
		return refusedBody{}
	}
	// The whole answer is kept, up to the size this request would read anyway:
	// the refusal may be handed back to the template, and a kept prefix would
	// hand it a shorter body than the host sent without reporting a truncation.
	// A read that stopped early is kept with the body, so the answer handed back
	// still says it is incomplete.
	saved, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	_ = resp.Body.Close()
	// A read that filled the limit may have stopped short of the answer: the
	// host announced more than was kept, or announced nothing and sent at
	// least this much. The kept bytes are then not the whole answer, and the
	// length handed back must not say they are.
	truncated := int64(len(saved)) == limit && resp.ContentLength != int64(len(saved))
	return refusedBody{data: saved, err: err, truncated: truncated}
}

// refusedBody is the answer kept from a refused attempt, with the error that
// stopped the read when there was one and whether the read stopped at the size
// limit rather than at the end of the answer.
type refusedBody struct {
	data      []byte
	err       error
	truncated bool
}

// restoreRetryAfterBody puts the drained body back on a refused response
// returned because the scan stopped waiting.
func restoreRetryAfterBody(resp *http.Response, saved refusedBody) {
	if resp == nil {
		return
	}
	resp.Body = io.NopCloser(&incompleteReadable{reader: bytes.NewReader(saved.data), err: saved.err})
	switch {
	case saved.err != nil:
		// The read stopped on an error, so how long the answer was is unknown
		// rather than the number of bytes kept.
		resp.ContentLength = -1
	case saved.truncated:
		// The capture stopped at the size limit, so the bytes kept are not the
		// whole answer. The length stays the one the host announced instead of
		// being rewritten to the bytes kept, which would say the answer was
		// complete. The scan reads a response that long the same way.
	case resp.ContentLength >= 0:
		resp.ContentLength = int64(len(saved.data))
	}
}

// incompleteReadable hands back the kept bytes and then the error the read
// stopped on, so a body that was not read completely still reports that.
type incompleteReadable struct {
	reader io.Reader
	err    error
}

func (r *incompleteReadable) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if err == io.EOF && r.err != nil {
		return n, r.err
	}
	return n, err
}

// retryAfterBodyLimit is the most of a refused answer the resend keeps: what the
// request would read from the response anyway, so the bytes kept are the bytes
// the template could have seen.
func (request *Request) retryAfterBodyLimit() int64 {
	// The kept answer is held to the size the scan would read from the same
	// response, which is one rule: a request without options reads the default.
	if request.options != nil && request.options.Options != nil {
		return int64(request.getEffectiveReadLimit())
	}
	if request.MaxSize > 0 {
		return int64(request.MaxSize)
	}
	return int64(MaxBodyRead)
}
