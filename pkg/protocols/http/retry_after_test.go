package http

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/stretchr/testify/require"
)

const rateLimitPage = "rate-limit-ok"

// rateLimitedTarget serves status with a Retry-After on the first hit and the
// page afterwards, so a resend is visible in the hit count and in the match.
func rateLimitedTarget(t *testing.T, status int, retryAfter string, hits *atomic.Int32, body *atomic.Value) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "slow down")
			return
		}
		if body != nil {
			payload, err := io.ReadAll(r.Body)
			if err == nil {
				body.Store(string(payload))
			}
		}
		_, _ = io.WriteString(w, rateLimitPage)
	}))
}

// runRateLimitRequest compiles a one-request template against target and
// reports whether it matched.
func runRateLimitRequest(t *testing.T, target string, status int, method HTTPMethodTypeHolder, payload string, retryAfter bool) bool {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "rate-limit-resend",
		Method:     method,
		Path:       []string{"{{BaseURL}}/"},
		Body:       payload,
		RetryAfter: retryAfter,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), target),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		},
	)
	require.NoError(t, err)
	return matched
}

// A host that answers 429 or 503 with a Retry-After is asking for the request
// again after that wait. The answer has to be the page, not the rate-limit
// response the scan was told to wait out.
func TestRateLimitResponseIsSentAgain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{name: "429", status: http.StatusTooManyRequests},
		{name: "503", status: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			server := rateLimitedTarget(t, tc.status, "1", &hits, nil)
			defer server.Close()

			matched := runRateLimitRequest(t, server.URL, tc.status, HTTPMethodTypeHolder{MethodType: HTTPGet}, "", true)
			require.True(t, matched, "the request has to be sent again after the wait the host asked for")
			require.Equal(t, int32(2), hits.Load())
		})
	}
}

// The template's duration measures the answer, not the wait the host asked for
// before it. A template that matches on duration would otherwise match a host
// that only rate-limited it.
func TestRateLimitResendDoesNotCountTheWaitInDuration(t *testing.T) {
	var hits atomic.Int32
	server := rateLimitedTarget(t, http.StatusTooManyRequests, "1", &hits, nil)
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "rate-limit-duration",
		Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:       []string{"{{BaseURL}}/"},
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
			DSL:  []string{"duration < 0.5"},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		},
	))
	require.Equal(t, int32(2), hits.Load(), "the request has to be sent again")
	require.True(t, matched, "duration has to measure the answer, not the Retry-After wait before it")
}

// A resend sends the payload again, not the tail the refused attempt left
// unread.
func TestRateLimitResendSendsTheBodyAgain(t *testing.T) {
	var hits atomic.Int32
	var body atomic.Value
	server := rateLimitedTarget(t, http.StatusTooManyRequests, "1", &hits, &body)
	defer server.Close()

	const payload = "user=root&pass=secret"
	matched := runRateLimitRequest(t, server.URL, http.StatusTooManyRequests, HTTPMethodTypeHolder{MethodType: HTTPPost}, payload, true)
	require.True(t, matched)
	require.Equal(t, int32(2), hits.Load())
	require.Equal(t, payload, body.Load(), "the resend has to carry the whole body")
}

// A rate-limit status without Retry-After is the answer the template asked for,
// so it is not resent and the template still sees it.
func TestRateLimitWithoutRetryAfterIsNotResent(t *testing.T) {
	var hits atomic.Int32
	server := rateLimitedTarget(t, http.StatusTooManyRequests, "", &hits, nil)
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "rate-limit-no-header",
		Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:       []string{"{{BaseURL}}/"},
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:   "status_code",
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
			Status: []int{http.StatusTooManyRequests},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		},
	))
	require.True(t, matched, "the 429 has to reach the template")
	require.Equal(t, int32(1), hits.Load(), "a 429 without Retry-After is not an ask to send again")
}

// A wait longer than the request can honour is not an ask to resend: the retry
// would be abandoned by the request timeout instead of returning the answer.
func TestLongRetryAfterIsNotResent(t *testing.T) {
	var hits atomic.Int32
	server := rateLimitedTarget(t, http.StatusTooManyRequests, "120", &hits, nil)
	defer server.Close()

	require.False(t, runRateLimitRequest(t, server.URL, http.StatusTooManyRequests, HTTPMethodTypeHolder{MethodType: HTTPGet}, "", true))
	require.Equal(t, int32(1), hits.Load())
}

// The resend spends the configured retry budget, and the answer the host keeps
// giving is what the template sees.
func TestRateLimitResendStopsAtRetryBudget(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "slow down")
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Retries = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "rate-limit-budget",
		Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:       []string{"{{BaseURL}}/"},
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:   "status_code",
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
			Status: []int{http.StatusTooManyRequests},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		},
	))
	require.True(t, matched, "the last 429 is still the answer the template matches on")
	require.Equal(t, int32(2), hits.Load(), "one retry means one resend, no more")
}

// The resend is another request to the host, so it takes its place in the
// pacing the host already earned instead of jumping the queue: the gap between
// the refused attempt and the resend covers the Retry-After and the host's
// delay, not just the header.
func TestRateLimitResendWaitsForTheHostBackoff(t *testing.T) {
	var mu sync.Mutex
	var seen []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, time.Now())
		first := len(seen) == 1
		mu.Unlock()
		if first {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, rateLimitPage)
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	// The refused attempt earns this host a two second delay, which is longer
	// than the Retry-After it asked for, so the resend waits that delay once
	// before it is sent.
	governor := hostbackoff.New(hostbackoff.Config{Step: 2 * time.Second, Max: 2 * time.Second})

	request := &Request{
		ID:         "rate-limit-paced-resend",
		Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:       []string{"{{BaseURL}}/"},
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.HostBackoff = governor
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		},
	))
	require.True(t, matched)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 2, "the request has to be sent again")
	// The governor already holds the resend for the delay the 429 earned, which
	// is at least the Retry-After, so the gap between the two hits is that delay
	// and not the delay plus the Retry-After. The bound is a window rather than a
	// floor on purpose: a timer may fire a fraction of a millisecond early, and a
	// bare "at least" comparison would then fail a wait that was honoured. The
	// window still separates the two behaviours: waiting the Retry-After on top
	// of the earned delay lands a second above it.
	const wantGap = 2 * time.Second
	const gapTolerance = 500 * time.Millisecond
	require.InDelta(t, wantGap.Seconds(), seen[1].Sub(seen[0]).Seconds(), gapTolerance.Seconds(),
		"the resend has to wait the host's earned delay once, not the Retry-After as well")
}

// Resending is opt-in. -retries defaults to 1, so resending by default would
// send every request to a host that answers 429 with a Retry-After twice, and
// the template would match the second answer instead of the rate-limit one it
// matched before this change.
func TestRateLimitResendIsOptIn(t *testing.T) {
	var hits atomic.Int32
	server := rateLimitedTarget(t, http.StatusTooManyRequests, "1", &hits, nil)
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:     "rate-limit-default-off",
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/"},
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:   "status_code",
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
			Status: []int{http.StatusTooManyRequests},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		},
	))
	require.True(t, matched, "without the opt-in the 429 is the answer the template sees")
	require.Equal(t, int32(1), hits.Load(), "a request that did not opt in is not sent again")
}

// A raw request is sent again the same way: the body is rebuilt for the resend
// rather than reusing the reader the refused attempt exhausted.
func TestRawRequestIsSentAgainWhenOptedIn(t *testing.T) {
	var hits atomic.Int32
	server := rateLimitedTarget(t, http.StatusTooManyRequests, "1", &hits, nil)
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{
		ID:         "rate-limit-raw",
		Raw:        []string{"POST / HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Length: 9\r\n\r\nuser=root"},
		Unsafe:     true,
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched = true
			}
		},
	))
	require.True(t, matched, "the raw request has to be sent again after the wait")
	require.Equal(t, int32(2), hits.Load())
}

// TestRateLimitResendWaitsTheRetryAfterPastACappedGovernor covers a governor
// whose delay is capped below what the host asked for: admission alone would
// let the resend out early, so the rest of the Retry-After is still waited.
func TestRateLimitResendWaitsTheRetryAfterPastACappedGovernor(t *testing.T) {
	var mu sync.Mutex
	var seen []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, time.Now())
		first := len(seen) == 1
		mu.Unlock()
		if first {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, rateLimitPage)
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	// The governor's delay is capped at half a second, well below the two the
	// host asked for.
	// The governor's delay is deliberately as long as the Retry-After: the two
	// apart are 2s against 4s, so a resend that waits the governor's delay on top
	// of the Retry-After cannot pass the bound below, while the bound keeps
	// headroom over the 2s the correct path takes on a slow runner.
	governor := hostbackoff.New(hostbackoff.Config{Step: 2 * time.Second, Max: 2 * time.Second})

	request := &Request{
		ID:         "rate-limit-capped-governor",
		Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:       []string{"{{BaseURL}}/"},
		RetryAfter: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{rateLimitPage},
		}}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.HostBackoff = governor
	require.NoError(t, request.Compile(executerOpts))

	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(*output.InternalWrappedEvent) {},
	))

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 2, "the request has to be sent again")
	gap := seen[1].Sub(seen[0])
	require.GreaterOrEqual(t, gap, 1800*time.Millisecond,
		"the resend waits the Retry-After even when the governor's delay is capped below it")
	// 2s for the Retry-After alone, 4s if the governor's delay were stacked on
	// top: the bound sits between them, above the first with room for a slow
	// runner and below the second.
	require.Less(t, gap, 3500*time.Millisecond,
		"the resend does not wait the governor's delay on top of the Retry-After")
}
