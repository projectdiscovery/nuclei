package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

// runWithHostLimit compiles request with limit as the per-host limit, runs it
// against server and reports whether it matched.
func runWithHostLimit(t *testing.T, request *Request, server *httptest.Server, limit *hostlimit.Controller) bool {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.QueueHostLimit = limit
	require.NoError(t, request.Compile(executerOpts))

	var matched atomic.Bool
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched.Store(true)
			}
		},
	)
	require.NoError(t, err)
	return matched.Load()
}

func okMatcher() operators.Operators {
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	return operators.Operators{Matchers: []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"found"},
	}}}
}

// throttleOnce answers the first request with a 429 and the rest normally.
func throttleOnce(hits *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("found"))
	}))
}

// A request answered with a 429 is sent again once the host's pause ends, so
// the template still matches.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestThrottledRequestIsResent(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		var hits atomic.Int32
		server := throttleOnce(&hits)
		limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 5, DefaultPause: 50 * time.Millisecond})

		//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
		request := &Request{
			Raw:       []string{"GET /x HTTP/1.1\nHost: {{Hostname}}\n\n"},
			Unsafe:    unsafe,
			Operators: okMatcher(),
		}
		start := time.Now()
		assert.True(t, runWithHostLimit(t, request, server, limit), "unsafe=%v: the resent request matched", unsafe)
		assert.Equal(t, int32(2), hits.Load(), "unsafe=%v: one resend", unsafe)
		assert.GreaterOrEqual(t, time.Since(start), 40*time.Millisecond, "unsafe=%v: the resend waited out the pause", unsafe)
		assert.Equal(t, uint64(1), limit.Stats().Resent)
		server.Close()
	}
}

// A race copy answered with a 429 is not sent again: alone after the pause it
// would no longer race the others.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestThrottledRaceRequestIsNotResent(t *testing.T) {
	var hits atomic.Int32
	server := throttleOnce(&hits)
	defer server.Close()
	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 5, DefaultPause: 50 * time.Millisecond})

	//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
	request := &Request{
		Raw:                []string{"GET /x HTTP/1.1\nHost: {{Hostname}}\n\n"},
		Race:               true,
		RaceNumberRequests: 3,
		Operators:          okMatcher(),
	}
	runWithHostLimit(t, request, server, limit)
	assert.Equal(t, int32(3), hits.Load(), "only the race copies were sent")
	assert.Equal(t, uint64(0), limit.Stats().Resent)
}

// Without a per-host limit, as in template-spray and host-spray, a 429 is
// not resent: those strategies behave as before.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestThrottledRequestWithoutHostLimit(t *testing.T) {
	var hits atomic.Int32
	server := throttleOnce(&hits)
	defer server.Close()

	//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
	request := &Request{Path: []string{"{{BaseURL}}/x"}, Operators: okMatcher()}
	assert.False(t, runWithHostLimit(t, request, server, nil))
	assert.Equal(t, int32(1), hits.Load())
}

// The payload requests of one template never exceed the host's limit,
// whatever -pc allows, and a host that hasn't answered yet gets two at a
// time.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestPayloadRequestsKeepToTheHostLimit(t *testing.T) {
	var (
		mu                    sync.Mutex
		inflight, peak, early int
		answered              atomic.Bool
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		inflight++
		peak = max(peak, inflight)
		if !answered.Load() {
			early = max(early, inflight)
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inflight--
		mu.Unlock()
		answered.Store(true)
		_, _ = w.Write([]byte("nothing"))
	}))
	defer server.Close()

	paths := make([]string, 40)
	for i := range paths {
		paths[i] = "p" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
	request := &Request{
		Path:      []string{"{{BaseURL}}/{{p}}"},
		Payloads:  map[string]any{"p": paths},
		Threads:   25,
		Operators: okMatcher(),
	}
	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 4})
	runWithHostLimit(t, request, server, limit)

	mu.Lock()
	defer mu.Unlock()
	assert.LessOrEqual(t, peak, 4, "requests in flight past the host's limit")
	assert.LessOrEqual(t, early, hostlimit.DefaultInitialLimit, "requests in flight before the host answered")
	assert.Equal(t, 4, limit.Limit(hostlimit.Key(server.URL, "")), "the limit opened up as the host answered")
}

// A request cancelled while it waits for its host's slot returns the
// cancellation without being sent.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestHostLimitWaitHonoursCancel(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("found"))
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 1})
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.QueueHostLimit = limit
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
	request := &Request{Path: []string{"{{BaseURL}}/x"}, Operators: okMatcher()}
	require.NoError(t, request.Compile(executerOpts))

	// the host's only slot is taken
	release, err := limit.Acquire(context.Background(), hostlimit.Key(server.URL, ""))
	require.NoError(t, err)
	defer release()

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, server.URL),
			make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
	}()
	select {
	case err := <-result:
		assert.ErrorIs(t, err, context.DeadlineExceeded, "the request returns the cancellation")
	case <-time.After(5 * time.Second):
		t.Fatal("the request stayed blocked after its context ended")
	}
	assert.Zero(t, hits.Load(), "nothing was sent")
}

// A request waiting for its host's slot follows the wait context of the worker
// that built it, so a first match elsewhere drops it before anything is sent.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestHostLimitSlotWaitFollowsWaitContext(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("found"))
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 1})
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.QueueHostLimit = limit
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
	request := &Request{Path: []string{"{{BaseURL}}/x"}, Operators: okMatcher()}
	require.NoError(t, request.Compile(executerOpts))

	// the host's only slot is taken
	release, err := limit.Acquire(context.Background(), hostlimit.Key(server.URL, ""))
	require.NoError(t, err)
	defer release()

	generator := request.newGenerator(false)
	inputData, payloads, _ := generator.nextValue()
	input := contextargs.NewWithInput(t.Context(), server.URL)
	generated, err := generator.Make(t.Context(), input, inputData, payloads, map[string]interface{}{})
	require.NoError(t, err)
	waitCtx, cancel := context.WithCancel(t.Context())
	generated.waitCtx = waitCtx

	result := make(chan error, 1)
	go func() {
		result <- request.executeRequest(input, generated, make(output.InternalEvent), false, func(*output.InternalWrappedEvent) {}, 0)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-result:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("the request stayed queued after its wait context ended")
	}
	assert.Zero(t, hits.Load(), "nothing was sent")
}

// Under the queue scheduler the host's limit is the only Retry-After handling:
// a throttled answer is sent once more, not once more by the Retry-After loop
// and again by the limit.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestHostLimitOwnsRetryAfter(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
	request := &Request{Path: []string{"{{BaseURL}}/x"}, RetryAfter: true, Operators: okMatcher()}
	runWithHostLimit(t, request, server, hostlimit.NewController(hostlimit.Config{MaxLimit: 4}))

	assert.Equal(t, int32(2), hits.Load(), "the throttled request is sent once more, by the limit only")
}
