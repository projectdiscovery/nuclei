package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// -rl bounds the requests a template sends, and the requests its redirects send
// are requests too. The limit used to be taken once per request, so the hops
// left it behind: a four-request chain went out in one millisecond at -rl 1.
//
//nolint:paralleltest // testutils.Init state is shared
func TestRedirectHopsTakeTheirRateLimitSlot(t *testing.T) {
	tests := []struct {
		name    string
		perHost bool
	}{
		{name: "global limit"},
		{name: "per-host limit", perHost: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var arrivals []time.Time
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				arrivals = append(arrivals, time.Now())
				mu.Unlock()

				hop, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
				if err != nil || hop >= 3 {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("done"))
					return
				}
				http.Redirect(w, r, fmt.Sprintf("/%d", hop+1), http.StatusFound)
			}))
			t.Cleanup(server.Close)

			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			options.RateLimit = 1
			options.RateLimitDuration = time.Second
			options.PerHostRateLimit = tt.perHost
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
			request := &httpprotocol.Request{
				ID:        "redirect-rate-limit",
				Path:      []string{"{{BaseURL}}/0"},
				Redirects: true,
				Operators: operators.Operators{
					Matchers: []*matchers.Matcher{{
						Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
						Status: []int{http.StatusOK},
					}},
				},
			}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   request.ID,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "redirect-rate-limit"},
			})
			// The runner leaves the global limiter unlimited when the per-host
			// one is on, so the pacing has to come from the host's limiter.
			if tt.perHost {
				executerOpts.RateLimiter.Stop()
				executerOpts.RateLimiter = utils.GetRateLimiter(context.Background(), 0, 0)
			}
			t.Cleanup(executerOpts.RateLimiter.Stop)
			executerOpts.HostErrorsCache = newDownHostErrorsCache(false)
			require.NoError(t, request.Compile(executerOpts))

			err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), server.URL),
				make(output.InternalEvent), make(output.InternalEvent),
				func(_ *output.InternalWrappedEvent) {})
			require.NoError(t, err)

			mu.Lock()
			got := append([]time.Time(nil), arrivals...)
			mu.Unlock()
			require.Len(t, got, 4, "the request and its three redirects must all be sent")
			for i := 1; i < len(got); i++ {
				gap := got[i].Sub(got[i-1])
				require.GreaterOrEqual(t, gap, 900*time.Millisecond,
					"request %d went out %s after the one before it, under a limit of one per second", i, gap)
			}
		})
	}
}

// Waiting for a redirect's slot happens inside the request, so the send deadline
// has to cover that queueing as well as the exchange with the host. A chain used
// to stop halfway when -timeout was smaller than the queueing.
//
//nolint:paralleltest // testutils.Init state is shared
func TestRedirectChainFitsTheSendTimeout(t *testing.T) {
	var mu sync.Mutex
	var arrivals []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()

		hop, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil || hop >= 3 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("done"))
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/%d", hop+1), http.StatusFound)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.RateLimit = 1
	options.RateLimitDuration = time.Second
	// the chain needs three seconds of queueing, well past the exchange timeout
	options.Timeout = 2
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID:        "redirect-rate-limit-timeout",
		Path:      []string{"{{BaseURL}}/0"},
		Redirects: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{http.StatusOK},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "redirect-rate-limit-timeout"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)
	executerOpts.HostErrorsCache = newDownHostErrorsCache(false)
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent), make(output.InternalEvent),
		func(_ *output.InternalWrappedEvent) {})
	require.NoError(t, err)

	mu.Lock()
	got := len(arrivals)
	mu.Unlock()
	require.Equal(t, 4, got, "the chain stopped before its destination, so the queueing was charged to the send timeout")
}

// A host that accepts the connection and never answers must not hold the worker
// for longer than -timeout. The queueing a redirect does for its rate-limit slot
// is the limiter's time, not the host's, so it cannot be reserved up front: at
// the default -rl 150 that reserved a full period for every hop the client may
// follow, ten seconds for a chain that never waited.
//
//nolint:paralleltest // testutils.Init state is shared
func TestRedirectToSilentHostKeepsTheExchangeTimeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/0" {
			http.Redirect(w, r, "/1", http.StatusFound)
			return
		}
		// the destination is reached and then says nothing
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); server.Close() })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.RateLimit = 150 // the default limit, one second period
	options.RateLimitDuration = time.Second
	options.Timeout = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID:        "redirect-silent-host",
		Path:      []string{"{{BaseURL}}/0"},
		Redirects: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{http.StatusOK},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "redirect-silent-host"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)
	executerOpts.HostErrorsCache = newDownHostErrorsCache(false)
	require.NoError(t, request.Compile(executerOpts))

	started := time.Now()
	_ = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent), make(output.InternalEvent),
		func(_ *output.InternalWrappedEvent) {})
	elapsed := time.Since(started)

	require.Less(t, elapsed, 3*time.Second,
		"the request held its worker for %s under a one-second timeout, so a redirect reserved time for hops that never waited", elapsed)
}

// A chain that runs out of time is a host that never answered, not a request
// that was called off. The send clock cancels its context instead of expiring
// it, so the client hands the error back as context.Canceled, and the governor
// dropped that as a cancelled sibling: under the default -rl a redirect
// following request that timed out never slowed its host.
//
//nolint:paralleltest // testutils.Init state is shared
func TestRedirectToSilentHostRecordsTheTimeoutOnTheHost(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/0" {
			http.Redirect(w, r, "/1", http.StatusFound)
			return
		}
		// the destination is reached and then says nothing
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); server.Close() })

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.RateLimit = 150 // the default limit, one second period
	options.RateLimitDuration = time.Second
	options.Timeout = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID:        "redirect-silent-host-backoff",
		Path:      []string{"{{BaseURL}}/0"},
		Redirects: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{http.StatusOK},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "redirect-silent-host-backoff"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)
	executerOpts.HostErrorsCache = newDownHostErrorsCache(false)
	governor := hostbackoff.New(hostbackoff.Config{Step: 30 * time.Second})
	executerOpts.HostBackoff = governor
	require.NoError(t, request.Compile(executerOpts))

	_ = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent), make(output.InternalEvent),
		func(_ *output.InternalWrappedEvent) {})

	key := hostratelimit.NormalizeHostPort(server.URL)
	require.NotZero(t, governor.Delay(key),
		"the chain ran out of time and the host it never answered was not slowed")
}

// A cross-host hop that waits on the target's host backoff uses the send clock
// like any other part of the chain. The client returns the redirect response
// alongside the error, so the outcome has to keep its deadline classification
// instead of reaching callers as a cancellation.
//
//nolint:paralleltest // testutils.Init state is shared
func TestRedirectBackoffTimeoutKeepsTheDeadlineClassification(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/1", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.RateLimit = 150 // the default limit, one second period
	options.RateLimitDuration = time.Second
	options.Timeout = 1
	options.GetTimeouts().HttpTimeout = 300 * time.Millisecond
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID:        "redirect-backoff-deadline",
		Path:      []string{"{{BaseURL}}/0"},
		Redirects: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{http.StatusOK},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "redirect-backoff-deadline"},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)
	executerOpts.HostErrorsCache = newDownHostErrorsCache(false)
	governor := hostbackoff.New(hostbackoff.Config{Step: 30 * time.Second})
	governor.Observe(hostratelimit.NormalizeHostPort(target.URL), http.StatusTooManyRequests, 0, nil)
	executerOpts.HostBackoff = governor
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), origin.URL),
		make(output.InternalEvent), make(output.InternalEvent),
		func(_ *output.InternalWrappedEvent) {})
	require.ErrorIs(t, err, context.DeadlineExceeded,
		"a redirect hop that ran out of time is a deadline, not a cancellation")
	require.NotErrorIs(t, err, context.Canceled)
}
