package http

import (
	"context"
	"crypto/md5"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	operatorpkg "github.com/projectdiscovery/nuclei/v3/pkg/operators"
	extractorpkg "github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	matcherpkg "github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestIndexedResponsePayloadCannotUseIndependentRequestThreads(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if request.URL.Path == "/first" {
			writer.WriteHeader(http.StatusCreated)
			return
		}
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	request := &Request{
		ID: "indexed-response-payload-threading",
		Raw: []string{
			"GET /first?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
			"GET /second?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
		},
		Threads:  10,
		Payloads: map[string]interface{}{"probe": []string{"one", "two"}},
		Operators: operatorsWithMatchers(&matcherpkg.Matcher{
			Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
			DSL:  []string{"status_code_1 == 201 && status_code_2 == 200"},
		}),
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOptions.RateLimiter = nil
	require.NoError(t, request.Compile(executerOptions))
	require.Zero(t, request.Threads)

	run := func() int {
		matched := 0
		err := request.ExecuteWithResults(
			contextargs.NewWithInput(t.Context(), server.URL),
			make(output.InternalEvent),
			make(output.InternalEvent),
			func(event *output.InternalWrappedEvent) {
				if event.OperatorsResult != nil && event.OperatorsResult.Matched {
					matched++
				}
			},
		)
		require.NoError(t, err)
		return matched
	}

	require.Equal(t, 2, run())
	require.Equal(t, int32(4), requests.Load())

	request.Threads = 10
	requests.Store(0)
	require.Zero(t, run())
	require.Equal(t, int32(4), requests.Load())
}

func TestDependentPayloadThreadsRejectSharedRequestState(t *testing.T) {
	newRequest := func() *Request {
		return &Request{Raw: []string{
			"GET /first HTTP/1.1\nHost: {{Hostname}}",
			"GET /second HTTP/1.1\nHost: {{Hostname}}",
		}}
	}

	base := newRequest()
	require.True(t, base.canRunDependentPayloadsConcurrently())

	iterating := newRequest()
	iterating.IterateAll = true
	require.False(t, iterating.canRunDependentPayloadsConcurrently())

	racing := newRequest()
	racing.Race = true
	require.False(t, racing.canRunDependentPayloadsConcurrently())

	pipelined := newRequest()
	pipelined.Pipeline = true
	require.False(t, pipelined.canRunDependentPayloadsConcurrently())

	once := newRequest()
	once.Raw[0] = "@once\n" + once.Raw[0]
	require.False(t, once.canRunDependentPayloadsConcurrently())
}

func TestIndexedResponsePayloadThreadsKeepPairsOrdered(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	// the pressure is injected: the guardian refreshes its own flag from the
	// machine's memory on a timer, so on a loaded runner it comes back on by
	// itself and the test measures something else
	t.Cleanup(protocolstate.OverrideLowMemory(false))

	var firstStarted atomic.Int32
	var firstActive atomic.Int32
	var maximumFirstActive atomic.Int32
	var outOfOrder atomic.Int32
	firstGate := make(chan struct{})
	firstDone := make(map[string]bool)
	var firstDoneMu sync.Mutex
	negativeProbe := fmt.Sprintf("%x", md5.Sum([]byte("two")))
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		probe := request.URL.Query().Get("probe")
		switch request.URL.Path {
		case "/first":
			active := firstActive.Add(1)
			for old := maximumFirstActive.Load(); active > old && !maximumFirstActive.CompareAndSwap(old, active); old = maximumFirstActive.Load() {
			}
			if firstStarted.Add(1) == 2 {
				close(firstGate)
			}
			select {
			case <-firstGate:
			case <-time.After(250 * time.Millisecond):
			}
			firstDoneMu.Lock()
			firstDone[probe] = true
			firstDoneMu.Unlock()
			firstActive.Add(-1)
			writer.WriteHeader(http.StatusCreated)
		case "/second":
			firstDoneMu.Lock()
			if !firstDone[probe] {
				outOfOrder.Add(1)
			}
			firstDoneMu.Unlock()
			if probe == negativeProbe {
				writer.WriteHeader(http.StatusNotFound)
				return
			}
			writer.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	request := &Request{
		ID: "indexed-response-payload-pairs",
		Raw: []string{
			"GET /first?probe={{md5(probe)}} HTTP/1.1\nHost: {{Hostname}}",
			"GET /second?probe={{md5(probe)}} HTTP/1.1\nHost: {{Hostname}}",
		},
		PayloadThreads: 2,
		Payloads:       map[string]interface{}{"probe": []string{"one", "two"}},
		Operators: operatorsWithMatchers(&matcherpkg.Matcher{
			Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
			DSL:  []string{"status_code_1 == 201 && status_code_2 == 200"},
		}),
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOptions.RateLimiter = nil
	require.NoError(t, request.Compile(executerOptions))

	var matches atomic.Int32
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matches.Add(1)
			}
		},
	))
	require.Equal(t, int32(1), matches.Load())
	require.Zero(t, outOfOrder.Load())
	require.Equal(t, int32(2), maximumFirstActive.Load())
	require.Len(t, firstDone, 2)
}

func TestDependentPayloadRateLimitWaitDoesNotExpireHTTPTimeout(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	options.PerHostRateLimit = true
	options.RateLimit = 1
	// The wait between requests has to stay far longer than the request
	// deadline, and the deadline has to stay far longer than a local round
	// trip: 200ms was not enough on a loaded windows runner, where the request
	// itself (not the wait) blew the deadline and failed the test.
	options.RateLimitDuration = 2 * time.Second
	options.SetTimeouts(&types.Timeouts{HttpTimeout: time.Second})
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var sent atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	request := &Request{
		ID: "dependent-payload-rate-wait",
		Raw: []string{
			"GET /first?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
			"GET /second?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
		},
		PayloadThreads: 2,
		Payloads: map[string]interface{}{
			"probe": []string{"one", "two"},
		},
		Operators: operatorsWithMatchers(&matcherpkg.Matcher{
			Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
			DSL:  []string{"status_code_1 == 200 && status_code_2 == 200"},
		}),
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOptions.RateLimiter = nil
	require.NoError(t, request.Compile(executerOptions))

	var matches atomic.Int32
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matches.Add(1)
			}
		},
	))
	require.Equal(t, int32(4), sent.Load())
	require.Equal(t, int32(2), matches.Load())
}

func TestDependentPayloadRateLimitedLastMatchAccounting(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	options.PerHostRateLimit = true
	options.RateLimit = 1
	options.RateLimitDuration = 20 * time.Millisecond
	// Shorter than the queued rate-limit wait (up to ~200ms for 10 workers) but
	// well above the ~15ms Windows timer tick, where a loopback request can time
	// out before it reaches the server.
	options.SetTimeouts(&types.Timeouts{HttpTimeout: 100 * time.Millisecond})
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var sent atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		sent.Add(1)
		if request.URL.Path == "/first" {
			writer.WriteHeader(http.StatusCreated)
			return
		}
		if request.URL.Query().Get("probe") == "key-50" {
			writer.WriteHeader(http.StatusOK)
			return
		}
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	keys := make([]string, 51)
	for i := range keys {
		keys[i] = fmt.Sprintf("key-%d", i)
	}
	request := &Request{
		ID: "dependent-payload-last-match",
		Raw: []string{
			"GET /first?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
			"GET /second?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
		},
		PayloadThreads:   10,
		StopAtFirstMatch: true,
		Payloads:         map[string]interface{}{"probe": keys},
		Operators: operatorsWithMatchers(&matcherpkg.Matcher{
			Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
			DSL:  []string{"status_code_1 == 201 && status_code_2 == 200"},
		}),
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOptions.RateLimiter = nil
	progressCounter := &payloadRequestProgress{Progress: executerOptions.Progress}
	executerOptions.Progress = progressCounter
	require.NoError(t, request.Compile(executerOptions))

	var matches atomic.Int32
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matches.Add(1)
			}
		},
	))
	require.Equal(t, int32(1), matches.Load())
	require.GreaterOrEqual(t, sent.Load(), int32(2))
	require.LessOrEqual(t, sent.Load(), int32(102))
	require.Equal(t, int64(sent.Load()), progressCounter.sent.Load())
	require.Equal(t, int64(102), progressCounter.sent.Load()+progressCounter.skipped.Load()+progressCounter.failed.Load())
	require.Zero(t, progressCounter.failed.Load())
}

func TestIndexedResponsePayloadThreadsStopAfterFirstMatch(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	// the pressure is injected: the guardian refreshes its own flag from the
	// machine's memory on a timer, so on a loaded runner it comes back on by
	// itself and the test measures something else
	t.Cleanup(protocolstate.OverrideLowMemory(false))

	// Miss payloads are held until the match is reported, otherwise a slow
	// match worker lets the other worker drain every miss before the stop.
	matched := make(chan struct{})
	var matchedOnce sync.Once
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		probe := request.URL.Query().Get("probe")
		if probe != "match" {
			select {
			case <-matched:
			case <-time.After(5 * time.Second):
			}
		}
		if request.URL.Path == "/first" {
			writer.WriteHeader(http.StatusCreated)
			return
		}
		if probe == "match" {
			writer.WriteHeader(http.StatusOK)
			return
		}
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	request := &Request{
		ID: "indexed-response-stop-first-match",
		Raw: []string{
			"GET /first?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
			"GET /second?probe={{probe}} HTTP/1.1\nHost: {{Hostname}}",
		},
		PayloadThreads:   2,
		StopAtFirstMatch: true,
		Payloads: map[string]interface{}{
			"probe": []string{"match", "miss-a", "miss-b", "miss-c"},
		},
		Operators: operatorsWithMatchers(&matcherpkg.Matcher{
			Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
			DSL:  []string{"status_code_1 == 201 && status_code_2 == 200"},
		}),
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOptions.RateLimiter = nil
	progressCounter := &payloadRequestProgress{Progress: executerOptions.Progress}
	executerOptions.Progress = progressCounter
	require.NoError(t, request.Compile(executerOptions))

	var matches atomic.Int32
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matches.Add(1)
				matchedOnce.Do(func() { close(matched) })
			}
		},
	))
	require.Equal(t, int32(1), matches.Load())
	require.Less(t, requests.Load(), int32(8))
	require.Equal(t, int64(request.Requests()), progressCounter.sent.Load()+progressCounter.skipped.Load()+progressCounter.failed.Load())
	require.Zero(t, progressCounter.failed.Load())
}

func TestIndexedResponsePayloadThreadsCoverAllFiveHundredResponses(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	// the pressure is injected: the guardian refreshes its own flag from the
	// machine's memory on a timer, so on a loaded runner it comes back on by
	// itself and the test measures something else
	t.Cleanup(protocolstate.OverrideLowMemory(false))

	var active atomic.Int32
	var maximum atomic.Int32
	var served atomic.Int32
	var keysMu sync.Mutex
	keys := make(map[string]int)
	// wanted is the overlap the running case needs, and the wait latches on
	// maximum, which only grows within a case: a handler holds until the case has
	// had that many requests open at once, so the peak does not depend on how the
	// runner schedules them. The deadline bounds the wait, so a case that never
	// reaches its overlap fails the assertion instead of hanging.
	var wanted atomic.Int32
	var caseDeadline atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		current := active.Add(1)
		for old := maximum.Load(); current > old && !maximum.CompareAndSwap(old, current); old = maximum.Load() {
		}
		key := strings.SplitN(request.URL.RawQuery, "=", 2)[0]
		keysMu.Lock()
		keys[key]++
		keysMu.Unlock()
		for maximum.Load() < wanted.Load() && time.Now().UnixNano() < caseDeadline.Load() {
			time.Sleep(time.Millisecond)
		}
		active.Add(-1)
		served.Add(1)
		writer.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	buckets := make([]string, 17)
	for i := range buckets {
		buckets[i] = fmt.Sprintf("bucket-%d", i)
	}
	for _, tc := range []struct {
		name           string
		payloadThreads int
		minimumActive  int32
		maximumActive  int32
		// latch is how many requests a case holds open at once before the server
		// answers any of them. It is above the ceiling in the guarded case, so a
		// guard that was skipped fills it and the ceiling catches the peak, while
		// the phase deadline bounds the wait when the guard is on.
		latch     int32
		lowMemory bool
	}{
		// The serial case latches two, one above its ceiling, so a guard that was
		// skipped lets the second request in and the ceiling catches it.
		{name: "serial", minimumActive: 1, maximumActive: 1, latch: 2},
		{name: "guarded", payloadThreads: 10, minimumActive: 1, maximumActive: 2, latch: 3, lowMemory: true},
		{name: "grouped", payloadThreads: 10, minimumActive: 5, latch: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(protocolstate.OverrideLowMemory(tc.lowMemory))
			maximum.Store(0)
			served.Store(0)
			wanted.Store(tc.latch)
			caseDeadline.Store(time.Now().Add(time.Second).UnixNano())
			keysMu.Lock()
			clear(keys)
			keysMu.Unlock()
			request := &Request{
				ID: "indexed-response-5xx-coverage-" + tc.name,
				Raw: []string{
					"GET /first?{{rand}}-{{md5(escape)}}-{{bucket}}=x HTTP/1.1\nHost: {{Hostname}}",
					"GET /second?{{rand}}-{{md5(escape)}}-{{bucket}}=x HTTP/1.1\nHost: {{Hostname}}",
				},
				PayloadThreads: tc.payloadThreads,
				AttackType:     generators.AttackTypeHolder{Value: generators.ClusterBombAttack},
				Payloads: map[string]interface{}{
					"escape": []string{"\v", "\f", "\x1c", "\x1d", "\x1e", "\x1f"},
					"bucket": buckets,
				},
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
					DSL:  []string{"status_code_2 == 200"},
				}),
				StopAtFirstMatch: true,
			}
			executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   request.ID,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
			})
			executerOptions.RateLimiter = nil
			require.NoError(t, executerOptions.Variables.UnmarshalJSON([]byte(`{"rand":"{{rand_base(5)}}"}`)))
			progressCounter := &payloadRequestProgress{Progress: executerOptions.Progress}
			executerOptions.Progress = progressCounter
			require.NoError(t, request.Compile(executerOptions))

			var matches atomic.Int32
			require.NoError(t, request.ExecuteWithResults(
				contextargs.NewWithInput(t.Context(), server.URL),
				make(output.InternalEvent),
				make(output.InternalEvent),
				func(event *output.InternalWrappedEvent) {
					if event.OperatorsResult != nil && event.OperatorsResult.Matched {
						matches.Add(1)
					}
				},
			))
			require.Zero(t, matches.Load())
			require.Equal(t, int32(204), served.Load())
			require.Equal(t, int64(204), progressCounter.sent.Load())
			require.Zero(t, progressCounter.skipped.Load())
			require.Zero(t, progressCounter.failed.Load())
			require.GreaterOrEqual(t, maximum.Load(), tc.minimumActive)
			if tc.maximumActive > 0 {
				require.LessOrEqual(t, maximum.Load(), tc.maximumActive)
			}
			keysMu.Lock()
			require.Len(t, keys, 102)
			for _, count := range keys {
				require.Equal(t, 2, count)
			}
			keysMu.Unlock()
		})
	}
}

func TestIndexedResponsePayloadThreadsPreserveCachePoisoningDetection(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	// the pressure is injected: the guardian refreshes its own flag from the
	// machine's memory on a timer, so on a loaded runner it comes back on by
	// itself and the test measures something else
	t.Cleanup(protocolstate.OverrideLowMemory(false))

	var mu sync.Mutex
	cache := make(map[string]string)
	var served atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		served.Add(1)
		key := strings.SplitN(request.URL.RawQuery, "=", 2)[0]
		mu.Lock()
		defer mu.Unlock()
		if request.URL.Path == "/first" {
			if request.Header.Get("X-Bucket") == "positive" {
				cache[key] = "alert(document.domain)"
			}
			writer.WriteHeader(http.StatusBadGateway)
			return
		}
		if value, ok := cache[key]; ok {
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write([]byte(value))
			return
		}
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	request := &Request{
		ID: "indexed-response-cache-poisoning",
		Raw: []string{
			"GET /first?{{rand}}-{{md5(escape)}}-{{bucket}}=x HTTP/1.1\nHost: {{Hostname}}\nX-Bucket: {{bucket}}",
			"GET /second?{{rand}}-{{md5(escape)}}-{{bucket}}=x HTTP/1.1\nHost: {{Hostname}}",
		},
		PayloadThreads: 2,
		AttackType:     generators.AttackTypeHolder{Value: generators.ClusterBombAttack},
		Payloads: map[string]interface{}{
			"escape": []string{"\v"},
			"bucket": []string{"positive", "negative"},
		},
		Operators: operatorsWithMatchers(&matcherpkg.Matcher{
			Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
			DSL:  []string{`contains(body_2, "alert(document.domain)") && status_code_2 == 200`},
		}),
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOptions.RateLimiter = nil
	require.NoError(t, executerOptions.Variables.UnmarshalJSON([]byte(`{"rand":"{{rand_base(5)}}"}`)))
	require.NoError(t, request.Compile(executerOptions))

	var matches atomic.Int32
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matches.Add(1)
			}
		},
	))
	require.Equal(t, int32(4), served.Load())
	require.Equal(t, int32(1), matches.Load())
	require.Len(t, cache, 1)
}

type payloadRequestProgress struct {
	progress.Progress
	sent    atomic.Int64
	skipped atomic.Int64
	failed  atomic.Int64
}

func (p *payloadRequestProgress) IncrementRequests() {
	p.sent.Add(1)
	p.Progress.IncrementRequests()
}

func (p *payloadRequestProgress) SetRequests(count uint64) {
	p.skipped.Add(int64(count))
	p.Progress.SetRequests(count)
}

func (p *payloadRequestProgress) IncrementFailedRequestsBy(count int64) {
	p.failed.Add(count)
	p.Progress.IncrementFailedRequestsBy(count)
}

func TestNeedsRequestConditionDurationReferences(t *testing.T) {
	tests := []struct {
		name    string
		request *Request
		want    bool
	}{
		{
			name: "duration indexed matcher dsl",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
					DSL:  []string{"duration_1 < 1"},
				}),
			},
			want: true,
		},
		{
			name: "duration indexed matcher part",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.WordsMatcher},
					Part: "duration_2",
				}),
			},
			want: true,
		},
		{
			name: "duration indexed extractor dsl",
			request: &Request{
				Operators: operatorsWithExtractors(&extractorpkg.Extractor{
					Type: extractorpkg.ExtractorTypeHolder{ExtractorType: extractorpkg.DSLExtractor},
					DSL:  []string{"duration_1"},
				}),
			},
			want: true,
		},
		{
			name: "deprecated req condition alone",
			request: &Request{
				ReqCondition: true,
			},
			want: false,
		},
		{
			name: "numbered text inside a string literal",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
					DSL:  []string{`contains(body, "user_1") && contains(body, 'id_22')`},
				}),
			},
			want: false,
		},
		{
			name: "reference after a literal with an unmatched template opener",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
					DSL:  []string{`contains(body, "{{") && status_code_1 == 200`},
				}),
			},
			want: true,
		},
		{
			name: "reference next to a string literal",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
					DSL:  []string{`contains(body_2, "user_1")`},
				}),
			},
			want: true,
		},
		{
			name: "template reference inside a string literal",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type:   matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.LLMMatcher},
					Inputs: []string{"compare {{body_1}} with the live page"},
				}),
			},
			want: true,
		},
		{
			name: "section marker reference after an apostrophe in an llm input",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type:   matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.LLMMatcher},
					Inputs: []string{"baseline's response: §body_1§"},
				}),
			},
			want: true,
		},
		{
			name: "template reference after an apostrophe in an llm input",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type:   matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.LLMMatcher},
					Inputs: []string{"baseline's response: {{body_1}}"},
				}),
			},
			want: true,
		},
		{
			name: "numbered text outside placeholders in an llm input",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type:   matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.LLMMatcher},
					Inputs: []string{"is user_1 shown in {{body}}"},
				}),
			},
			want: false,
		},
		{
			name: "reference after template delimiters split across literals",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
					DSL:  []string{`contains(body, "{{") && contains(body, '}}') && status_code_1 == 200`},
				}),
			},
			want: true,
		},
		{
			name: "unsuffixed duration",
			request: &Request{
				Operators: operatorsWithMatchers(&matcherpkg.Matcher{
					Type: matcherpkg.MatcherTypeHolder{MatcherType: matcherpkg.DSLMatcher},
					DSL:  []string{"duration < 1"},
				}),
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.request.NeedsRequestCondition())
		})
	}
}

func TestHTTPDurationRequestIDPrefixUsesID(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{
		ID:   "probe",
		Name: "display-name",
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-http-prefix",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.IsMultiProtocol = true

	input := contextargs.NewWithInput(context.Background(), "http://example.com")
	executerOpts.AddTemplateVars(input.MetaInput, request.Type(), request.GetID(), output.InternalEvent{
		"duration":   float64(1),
		"duration_1": float64(0.5),
	})

	values := executerOpts.GetTemplateCtx(input.MetaInput).GetAll()
	require.Equal(t, float64(1), values["probe_duration"])
	require.Equal(t, float64(0.5), values["probe_duration_1"])
	require.NotContains(t, values, "display-name_duration")
}

func operatorsWithMatchers(matchers ...*matcherpkg.Matcher) operatorpkg.Operators {
	return operatorpkg.Operators{Matchers: matchers}
}

func operatorsWithExtractors(extractors ...*extractorpkg.Extractor) operatorpkg.Operators {
	return operatorpkg.Operators{Extractors: extractors}
}

func TestIsolatedCookieJarPreservesRestrictionsAndDeletes(t *testing.T) {
	base, err := cookiejar.New(nil)
	require.NoError(t, err)

	httpsApp, err := url.Parse("https://example.com/app/login")
	require.NoError(t, err)
	httpApp, err := url.Parse("http://example.com/app/a")
	require.NoError(t, err)
	httpsOther, err := url.Parse("https://example.com/other")
	require.NoError(t, err)
	httpsAppSub, err := url.Parse("https://example.com/app/b")
	require.NoError(t, err)

	base.SetCookies(httpsApp, []*http.Cookie{
		{Name: "sid", Value: "secret", Path: "/app", Secure: true},
		{Name: "theme", Value: "dark", Path: "/"},
	})

	isoA, err := newIsolatedCookieJar(base)
	require.NoError(t, err)
	isoB, err := newIsolatedCookieJar(base)
	require.NoError(t, err)

	// Secure and Path attributes from the parent jar are preserved: httpApp receives
	// non-Secure theme=dark but must not receive Secure sid=secret.
	gotHTTP := isoA.Cookies(httpApp)
	require.Len(t, gotHTTP, 1, "Secure cookie must not be sent over plain HTTP")
	require.Equal(t, "theme", gotHTTP[0].Name)
	gotOther := isoA.Cookies(httpsOther)
	require.Len(t, gotOther, 1)
	require.Equal(t, "theme", gotOther[0].Name)

	gotApp := isoA.Cookies(httpsAppSub)
	require.Len(t, gotApp, 2)

	// Overrides and deletions in isoA stay isolated from isoB and base.
	isoA.SetCookies(httpsAppSub, []*http.Cookie{
		{Name: "sid", Value: "deleted", Path: "/app", MaxAge: -1},
		{Name: "theme", Value: "light", Path: "/"},
	})

	afterDel := isoA.Cookies(httpsAppSub)
	require.Len(t, afterDel, 1)
	require.Equal(t, "theme", afterDel[0].Name)
	require.Equal(t, "light", afterDel[0].Value)

	// isoB and base still see the original parent cookies untouched.
	require.Len(t, isoB.Cookies(httpsAppSub), 2)
	require.Len(t, base.Cookies(httpsAppSub), 2)
}
