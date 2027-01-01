package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/utils/errkit"
)

const (
	skipTestName = "test"
	// schemelessTarget has no scheme, so its own address is 127.0.0.1:80 while
	// its requests go to https, which is 127.0.0.1:443.
	schemelessTarget  = "127.0.0.1"
	schemelessAddress = "127.0.0.1:443"
	skipPathA         = "{{BaseURL}}/a"
	skipPathB         = "{{BaseURL}}/b"
	skipPathC         = "{{BaseURL}}/c"
	skipPathN         = "{{BaseURL}}/n"
	skipPathPayload   = "{{BaseURL}}/n?x={{v}}"
	skipOK            = "ok"
	// skipMessage is what the engine writes for a target it skips.
	skipMessage = "host was skipped as it was found unresponsive"
)

func methodGet() httpprotocol.HTTPMethodTypeHolder {
	return httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPGet}
}

// skipProgress counts what the progress display would show: requests that
// count as done, and errors.
type skipProgress struct {
	testutils.MockProgressClient

	requests atomic.Int64
	errors   atomic.Int64
	skipped  atomic.Int64
	// onRequest, when set before the request runs, is called with the count
	// after each IncrementRequests.
	onRequest func(count int64)
}

func (p *skipProgress) IncrementRequests() {
	count := p.requests.Add(1)
	if p.onRequest != nil {
		p.onRequest(count)
	}
}

func (p *skipProgress) IncrementSkippedUnresolved(count int64) { p.skipped.Add(count) }

func (p *skipProgress) SkippedUnresolved() uint64 { return uint64(p.skipped.Load()) }

func (p *skipProgress) SetRequests(count uint64) {
	p.requests.Add(int64(count)) //nolint:gosec // test counters stay small
}

func (p *skipProgress) IncrementErrorsBy(count int64) { p.errors.Add(count) }

func (p *skipProgress) IncrementFailedRequestsBy(count int64) {
	p.requests.Add(count)
	p.errors.Add(count)
}

// downHostErrorsCache reports the addresses in down as unresponsive. With
// markOnError, an address that fails a request joins them, as it does once a
// host has failed enough times.
type downHostErrorsCache struct {
	mu          sync.Mutex
	down        map[string]bool
	markOnError bool
	// downAfter, when set, makes every address unresponsive once Check has
	// been called that many times, as another template can do mid-run.
	downAfter int32
	checks    atomic.Int32
	recorded  atomic.Int32
	// onCheck, when set, is called with the address of each Check.
	onCheck func(address string)
}

//nolint:exhaustruct,exhaustruct_v5 // the counters start at zero
func newDownHostErrorsCache(markOnError bool, addresses ...string) *downHostErrorsCache {
	cache := &downHostErrorsCache{down: map[string]bool{}, markOnError: markOnError}
	for _, address := range addresses {
		cache.down[address] = true
	}

	return cache
}

func (c *downHostErrorsCache) SetVerbose(bool) {}

func (c *downHostErrorsCache) Close() {}

func (c *downHostErrorsCache) Remove(*contextargs.Context) {
	c.recorded.Add(1)
}

func (c *downHostErrorsCache) MarkFailed(protoType string, ctx *contextargs.Context, err error) {
	c.MarkFailedOrRemove(protoType, ctx, err)
}

func (c *downHostErrorsCache) MarkFailedOrRemove(_ string, ctx *contextargs.Context, err error) {
	c.recorded.Add(1)

	if err == nil || !c.markOnError {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.down[ctx.MetaInput.Address()] = true
}

func (c *downHostErrorsCache) Check(_ string, ctx *contextargs.Context) bool {
	if c.onCheck != nil {
		c.onCheck(ctx.MetaInput.Address())
	}
	if c.downAfter > 0 && c.checks.Add(1) > c.downAfter {
		return true
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.down[ctx.MetaInput.Address()]
}

func (c *downHostErrorsCache) IsPermanentErr(*contextargs.Context, error) bool { return false }

// compileWithCache compiles request with cache as its host errors cache and a
// progress that counts.
func compileWithCache(t *testing.T, request *httpprotocol.Request, cache *downHostErrorsCache) *skipProgress {
	t.Helper()

	return compileWithBudget(t, request, cache, nil)
}

// compileWithBudget is compileWithCache with budget as the request-body
// budget, unless it is nil.
func compileWithBudget(
	t *testing.T, request *httpprotocol.Request, cache *downHostErrorsCache, budget *httpbody.Budget,
) *skipProgress {
	t.Helper()

	return compileWithFeatures(t, request, cache, budget, nil)
}

// compileWithHostLimit is compileWithCache with adaptive concurrency limited
// by hostLimit, unless it is nil.
func compileWithHostLimit(
	t *testing.T, request *httpprotocol.Request, cache *downHostErrorsCache, hostLimit *hostlimit.Limiter,
) *skipProgress {
	t.Helper()

	return compileWithFeatures(t, request, cache, nil, hostLimit)
}

//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func compileWithFeatures(
	t *testing.T,
	request *httpprotocol.Request,
	cache *downHostErrorsCache,
	budget *httpbody.Budget,
	hostLimit *hostlimit.Limiter,
) *skipProgress {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: skipTestName},
	})
	t.Cleanup(executerOpts.RateLimiter.Stop)

	progress := &skipProgress{}
	executerOpts.Progress = progress
	executerOpts.HostErrorsCache = cache

	if budget != nil {
		executerOpts.RequestBodyBudget = budget
	}
	if hostLimit != nil {
		executerOpts.HostLimit = hostLimit
	}

	require.NoError(t, request.Compile(executerOpts))

	return progress
}

// executeSkippable runs request on input and returns the events it produced
// and its error.
func executeSkippable(request *httpprotocol.Request, input string) (int, error) {
	var count atomic.Int32

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), input),
		make(output.InternalEvent), make(output.InternalEvent),
		func(*output.InternalWrappedEvent) { count.Add(1) })

	return int(count.Load()), err
}

// closedAddress returns an address nothing listens on.
func closedAddress(t *testing.T) string {
	t.Helper()

	var config net.ListenConfig

	listener, err := config.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	return address
}

// serverCountingHits serves skipOK and counts the requests it gets.
func serverCountingHits(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var received atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)

		_, _ = fmt.Fprint(w, skipOK)
	}))
	t.Cleanup(server.Close)

	return server, &received
}

// skipCase is a request that one of the execution paths stops before it is sent.
type skipCase struct {
	name    string
	request *httpprotocol.Request
	input   string
	address string
}

// skipCases lists the paths of an HTTP request: each of them has its own
// check for an unresponsive address.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func skipCases() []skipCase {
	payloads := map[string]any{"v": []string{"1", "2", "3"}}

	return []skipCase{
		{
			name:    "sequential",
			request: &httpprotocol.Request{ID: "skip-sequential", Method: methodGet(), Path: []string{skipPathA, skipPathB}},
			input:   schemelessTarget,
			address: schemelessAddress,
		},
		{
			name: "parallel",
			request: &httpprotocol.Request{
				ID: "skip-parallel", Method: methodGet(), Path: []string{skipPathPayload}, Threads: 2, Payloads: payloads,
			},
			input:   schemelessTarget,
			address: schemelessAddress,
		},
		{
			name: "race",
			request: &httpprotocol.Request{
				ID: "skip-race", Method: methodGet(), Path: []string{skipPathN}, Race: true, RaceNumberRequests: 2,
			},
			input:   schemelessTarget,
			address: schemelessAddress,
		},
		{
			name: "pipeline",
			request: &httpprotocol.Request{
				ID: "skip-pipeline", Method: methodGet(), Path: []string{skipPathA, skipPathB}, Pipeline: true,
			},
			input:   schemelessTarget,
			address: schemelessAddress,
		},
		{
			name: "fuzzing",
			request: &httpprotocol.Request{ID: "skip-fuzzing", Fuzzing: []*fuzz.Rule{{
				Part: "query", Type: "postfix", Mode: "single", Fuzz: fuzz.SliceOrMapSlice{Value: []string{"x1", "x2"}},
			}}},
			input:   "http://127.0.0.1:1/?a=1",
			address: "127.0.0.1:1",
		},
	}
}

// A request that is not sent because its address is unresponsive reports
// that, whichever path stops it, and does not count as an error (#8196). The
// requests of most cases go to an address other than the target's own.
//
//nolint:paralleltest // testutils.Init state is shared
func TestSkippedRequestsReportUnresponsiveAddress(t *testing.T) {
	for _, test := range skipCases() {
		t.Run(test.name, func(t *testing.T) {
			cache := newDownHostErrorsCache(false, test.address)
			progress := compileWithCache(t, test.request, cache)

			events, err := executeSkippable(test.request, test.input)

			require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
			require.EqualError(t, err, skipMessage)
			require.Zero(t, events, "no request is sent, so there is no event")
			require.Zero(t, cache.recorded.Load(), "a skip is not a request outcome the cache records")
			require.Zero(t, progress.errors.Load(), "a skipped request does not count as an error")
		})
	}
}

// A request skipped for its address reports unresponsive, but one whose
// template has an error matcher must still run to explain the failure.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestFuzzingErrorMatcherBypassesUnresponsiveAddress(t *testing.T) {
	address := closedAddress(t)
	request := &httpprotocol.Request{
		ID: "fuzz-error-matcher",
		Fuzzing: []*fuzz.Rule{{
			Part: "query", Type: "postfix", Mode: "single", Fuzz: fuzz.SliceOrMapSlice{Value: []string{"1"}},
		}},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher},
				Errors: []string{"connection"},
			}},
		},
	}
	compileWithCache(t, request, newDownHostErrorsCache(false, address))

	events, err := executeSkippable(request, "http://"+address+"/?a=1")

	require.NotErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	require.Positive(t, events, "the error matcher reports the failed request")
}

// A skipped request does not end the block, since the requests after it can go
// to another address. The skip is reported with the requests that were sent,
// and every request counts as processed once (#7838), but not as an error.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestSkipAfterSentRequestReportsSkip(t *testing.T) {
	server, received := serverCountingHits(t)
	other := closedAddress(t)
	request := &httpprotocol.Request{
		ID:     "skip-after-sent",
		Method: methodGet(),
		Path:   []string{skipPathA, "http://" + other + "/b", skipPathC},
	}
	progress := compileWithCache(t, request, newDownHostErrorsCache(false, other))

	_, err := executeSkippable(request, server.URL)

	require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	require.EqualValues(t, 2, received.Load(), "the requests around the skipped one are sent")
	require.EqualValues(t, 3, progress.requests.Load(), "every request is processed")
	require.Zero(t, progress.errors.Load())
}

// A request skipped for its address is not sent, so it does not take a
// rate-limit token that every other template shares. The limiter here has one
// token for an hour, and the first request takes it: a skipped request that
// waited for another would run out the deadline.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestSkippedRequestTakesNoRateLimitToken(t *testing.T) {
	server, received := serverCountingHits(t)
	down := closedAddress(t)
	request := &httpprotocol.Request{
		ID:     "skip-takes-no-token",
		Method: methodGet(),
		Path:   []string{skipPathA, "http://" + down + "/1", "http://" + down + "/2", "http://" + down + "/3"},
	}

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: skipTestName},
	})
	progress := &skipProgress{}
	executerOpts.Progress = progress
	executerOpts.HostErrorsCache = newDownHostErrorsCache(false, down)
	require.NoError(t, request.Compile(executerOpts))

	executerOpts.RateLimiter.Stop()

	executerOpts.RateLimiter = ratelimit.New(t.Context(), 1, time.Hour)
	t.Cleanup(executerOpts.RateLimiter.Stop)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	err := request.ExecuteWithResults(contextargs.NewWithInput(ctx, server.URL),
		make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})

	require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	require.EqualValues(t, 1, received.Load())
	require.EqualValues(t, 4, progress.requests.Load(), "every request is processed")
	require.Zero(t, progress.errors.Load())
}

// serverPort returns the port server listens on.
func serverPort(t *testing.T, server *httptest.Server) string {
	t.Helper()

	address, err := url.Parse(server.URL)
	require.NoError(t, err)

	return address.Port()
}

// The target's own address is down, but a request to another port of the same
// host is not. The skip of the first requests does not stop the one after
// them (#8201).
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestSkipDoesNotStopSequentialRequestToOtherPort(t *testing.T) {
	server, received := serverCountingHits(t)
	cache := newDownHostErrorsCache(false, schemelessAddress)
	request := &httpprotocol.Request{
		ID:     "skip-other-port-sequential",
		Method: methodGet(),
		Path:   []string{skipPathA, skipPathB, "http://{{Host}}:" + serverPort(t, server) + "/"},
	}
	progress := compileWithCache(t, request, cache)

	events, err := executeSkippable(request, "https://"+schemelessTarget)

	require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	require.Equal(t, 1, events)
	require.EqualValues(t, 1, received.Load(), "the request to the open port is sent")
	require.EqualValues(t, 3, progress.requests.Load(), "every request is processed")
	require.Zero(t, progress.errors.Load(), "a skipped request does not count as an error")
	require.EqualValues(t, 1, cache.recorded.Load(), "only the sent request is recorded")
}

// The payload requests go to an open port of the target while the target's own
// port is down, as in a template that probes another port (#8201).
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestParallelRequestsToOtherPortAreSent(t *testing.T) {
	server, received := serverCountingHits(t)
	request := &httpprotocol.Request{
		ID:       "other-port-parallel",
		Method:   methodGet(),
		Path:     []string{"http://{{Host}}:" + serverPort(t, server) + "/?x={{v}}"},
		Threads:  2,
		Payloads: map[string]any{"v": []string{"1", "2", "3"}},
	}
	progress := compileWithCache(t, request, newDownHostErrorsCache(false, schemelessAddress))

	_, err := executeSkippable(request, "https://"+schemelessTarget)

	require.NoError(t, err)
	require.EqualValues(t, 3, received.Load(), "every payload request is sent")
	require.EqualValues(t, 3, progress.requests.Load())
	require.Zero(t, progress.errors.Load())
}

// A down address skips only its own requests: the ones to the other address
// are sent, and the skip is reported once the block ends.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestParallelSkipDoesNotStopRequestsToOtherAddress(t *testing.T) {
	server, received := serverCountingHits(t)
	down := closedAddress(t)
	request := &httpprotocol.Request{
		ID:       "skip-other-address-parallel",
		Method:   methodGet(),
		Path:     []string{"http://" + down + "/?x={{v}}", "{{BaseURL}}/?x={{v}}"},
		Threads:  2,
		Payloads: map[string]any{"v": []string{"1", "2"}},
	}
	progress := compileWithCache(t, request, newDownHostErrorsCache(false, down))

	_, err := executeSkippable(request, server.URL)

	require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	require.EqualValues(t, 2, received.Load(), "the requests to the live server are sent")
	require.EqualValues(t, 4, progress.requests.Load(), "every request is processed once")
	require.Zero(t, progress.errors.Load(), "a skipped request does not count as an error")
}

// An address that fails while the block runs skips its later requests, and the
// requests to the other address go on. The failure is the error to report, not
// the skips after it.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestParallelFailureDoesNotStopRequestsToOtherAddress(t *testing.T) {
	server, received := serverCountingHits(t)
	closed := closedAddress(t)
	request := &httpprotocol.Request{
		ID:     "failure-other-address-parallel",
		Method: methodGet(),
		Path:   []string{"http://" + closed + "/?x={{v}}", "{{BaseURL}}/?x={{v}}"},
		// one worker, so the first failure marks the address before the next one runs
		Threads:  1,
		Payloads: map[string]any{"v": []string{"1", "2", "3"}},
	}
	progress := compileWithCache(t, request, newDownHostErrorsCache(true))

	_, err := executeSkippable(request, server.URL)

	require.Error(t, err)
	require.NotErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	require.Contains(t, err.Error(), closed)
	require.EqualValues(t, 3, received.Load(), "the requests to the live server are sent")
	require.EqualValues(t, 1, progress.errors.Load(), "only the request that failed counts as an error")
	require.EqualValues(t, 6, progress.requests.Load(), "every request is processed once")
}

// The address can turn unresponsive while the requests run, as another
// template can mark it. The requests that are left report the skip, wherever
// the execution notices it.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestSkipDuringExecutionReportsUnresponsiveAddress(t *testing.T) {
	const requests = 30

	payloads := make([]string, requests)
	for i := range payloads {
		payloads[i] = strconv.Itoa(i)
	}

	tests := []struct {
		name    string
		request *httpprotocol.Request
	}{
		{
			name: "parallel",
			request: &httpprotocol.Request{
				ID: "skip-during-parallel", Method: methodGet(), Path: []string{skipPathPayload},
				Threads: 2, Payloads: map[string]any{"v": payloads},
			},
		},
		{
			name: "race",
			request: &httpprotocol.Request{
				ID: "skip-during-race", Method: methodGet(), Path: []string{skipPathN},
				Race: true, RaceNumberRequests: requests,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, received := serverCountingHits(t)
			cache := newDownHostErrorsCache(false)
			cache.downAfter = 5
			progress := compileWithCache(t, test.request, cache)

			_, err := executeSkippable(test.request, server.URL)

			require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
			require.Less(t, received.Load(), int32(requests), "the requests after the skip are not sent")
			require.Zero(t, progress.errors.Load())
		})
	}
}

// A request error the execution already hit is the error to report, not the
// skip of the requests after it.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestRequestErrorWinsOverSkip(t *testing.T) {
	closed := closedAddress(t)

	t.Run("sequential", func(t *testing.T) {
		request := &httpprotocol.Request{
			ID:     "error-wins-sequential",
			Method: methodGet(),
			Path:   []string{"http://" + closed + "/a", "http://" + closed + "/b"},
		}
		compileWithCache(t, request, newDownHostErrorsCache(true))

		_, err := executeSkippable(request, "http://"+closed)

		require.Error(t, err)
		require.NotErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
		require.Contains(t, err.Error(), closed)
	})

	t.Run("parallel", func(t *testing.T) {
		request := &httpprotocol.Request{
			ID:     "error-wins-parallel",
			Method: methodGet(),
			Path:   []string{"http://" + closed + "/n?x={{v}}"},
			// one worker, so the first failure marks the address before the next payload
			Threads:  1,
			Payloads: map[string]any{"v": []string{"1", "2", "3", "4"}},
		}
		compileWithCache(t, request, newDownHostErrorsCache(true))

		_, err := executeSkippable(request, "http://"+closed)

		require.Error(t, err)
		require.NotErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
		require.Contains(t, err.Error(), closed)
	})
}

// A redirect to a denied or unresolvable host fails fastdialer without an
// address attribute on the error, yet must be keyed to the redirect host so
// the original live target is not dropped as permanently unresponsive (#8190).
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestRedirectFailureDoesNotDropOriginalTarget(t *testing.T) {
	const deniedRedirectHost = "denied-redirect.invalid"

	redirectServer := func(t *testing.T, location string) *httptest.Server {
		t.Helper()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/admin" {
				http.Redirect(w, r, location, http.StatusFound)
				return
			}
			_, _ = fmt.Fprint(w, skipOK)
		}))
		t.Cleanup(server.Close)

		return server
	}

	status200 := operators.Operators{
		Matchers: []*matchers.Matcher{{
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
			Status: []int{http.StatusOK},
		}},
	}

	compileWithRealCache := func(t *testing.T, request *httpprotocol.Request, cache hosterrorscache.CacheInterface) {
		t.Helper()

		options := testutils.DefaultOptions.Copy()
		options.SetExecutionID(t.Name())
		options.ExcludeTargets = []string{deniedRedirectHost}
		testutils.Init(options)
		t.Cleanup(func() { testutils.Cleanup(options) })

		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   request.ID,
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: skipTestName},
		})
		t.Cleanup(executerOpts.RateLimiter.Stop)
		executerOpts.ProtocolType = templateTypes.HTTPProtocol
		executerOpts.HostErrorsCache = cache

		require.NoError(t, request.Compile(executerOpts))
	}

	t.Run("sequential same block", func(t *testing.T) {
		server := redirectServer(t, "http://"+deniedRedirectHost+"/login")
		cache := hosterrorscache.New(30, hosterrorscache.DefaultMaxHostsCount, nil)
		request := &httpprotocol.Request{
			ID:           "redirect-seq",
			Method:       methodGet(),
			Path:         []string{"{{BaseURL}}/admin", "{{BaseURL}}/ok", "{{BaseURL}}/also-ok"},
			Redirects:    true,
			MaxRedirects: 2,
			Operators:    status200,
		}
		compileWithRealCache(t, request, cache)

		events, err := executeSkippable(request, server.URL)

		require.Error(t, err)
		require.NotErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
		require.Equal(t, 2, events, "requests after the failed redirect must still execute and match")
		require.False(t, cache.Check("http", contextargs.NewWithInput(t.Context(), server.URL)))
		require.True(t, cache.Check("http", contextargs.NewWithInput(t.Context(), "http://"+deniedRedirectHost)))
	})

	t.Run("separate template after redirect failure", func(t *testing.T) {
		server := redirectServer(t, "http://"+deniedRedirectHost+"/login")
		cache := hosterrorscache.New(30, hosterrorscache.DefaultMaxHostsCount, nil)

		req1 := &httpprotocol.Request{
			ID:           "redirect-tpl-1",
			Method:       methodGet(),
			Path:         []string{"{{BaseURL}}/admin"},
			Redirects:    true,
			MaxRedirects: 2,
		}
		compileWithRealCache(t, req1, cache)
		_, err := executeSkippable(req1, server.URL)
		require.Error(t, err)

		req2 := &httpprotocol.Request{
			ID:        "redirect-tpl-2",
			Method:    methodGet(),
			Path:      []string{"{{BaseURL}}/ok"},
			Operators: status200,
		}
		compileWithRealCache(t, req2, cache)
		events, err := executeSkippable(req2, server.URL)

		require.NoError(t, err)
		require.Equal(t, 1, events, "later templates against the live target must not be skipped")
	})

	t.Run("parallel same block", func(t *testing.T) {
		server := redirectServer(t, "http://"+deniedRedirectHost+"/login")
		cache := hosterrorscache.New(30, hosterrorscache.DefaultMaxHostsCount, nil)
		request := &httpprotocol.Request{
			ID:           "redirect-parallel",
			Method:       methodGet(),
			Path:         []string{"{{BaseURL}}/{{p}}"},
			Threads:      2,
			Payloads:     map[string]any{"p": []string{"admin", "ok", "also-ok"}},
			Redirects:    true,
			MaxRedirects: 2,
			Operators:    status200,
		}
		compileWithRealCache(t, request, cache)

		events, err := executeSkippable(request, server.URL)

		require.Error(t, err)
		require.NotErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
		require.Equal(t, 2, events, "sibling parallel requests must not be cancelled or skipped")
		require.False(t, cache.Check("http", contextargs.NewWithInput(t.Context(), server.URL)))
	})

	t.Run("redirect to closed port on same host", func(t *testing.T) {
		closed := closedAddress(t)
		server := redirectServer(t, "http://"+closed+"/login")
		cache := hosterrorscache.New(30, hosterrorscache.DefaultMaxHostsCount, nil)
		request := &httpprotocol.Request{
			ID:           "redirect-closed-port",
			Method:       methodGet(),
			Path:         []string{"{{BaseURL}}/admin", "{{BaseURL}}/ok"},
			Redirects:    true,
			MaxRedirects: 2,
			Operators:    status200,
		}
		compileWithRealCache(t, request, cache)

		events, err := executeSkippable(request, server.URL)

		require.Error(t, err)
		require.Equal(t, 1, events)
		require.False(t, cache.Check("http", contextargs.NewWithInput(t.Context(), server.URL)))
		require.True(t, cache.Check("http", contextargs.NewWithInput(t.Context(), "http://"+closed)))
	})

	t.Run("custom CacheInterface receives redirect target", func(t *testing.T) {
		server := redirectServer(t, "http://"+deniedRedirectHost+"/login")
		cache := newDownHostErrorsCache(true)
		request := &httpprotocol.Request{
			ID:           "redirect-custom-cache",
			Method:       methodGet(),
			Path:         []string{"{{BaseURL}}/admin", "{{BaseURL}}/ok"},
			Redirects:    true,
			MaxRedirects: 2,
			Operators:    status200,
		}
		compileWithRealCache(t, request, cache)

		events, err := executeSkippable(request, server.URL)

		require.Error(t, err)
		require.Equal(t, 1, events)
		require.False(t, cache.Check("http", contextargs.NewWithInput(t.Context(), server.URL)))
		require.True(t, cache.Check("http", contextargs.NewWithInput(t.Context(), "http://"+deniedRedirectHost)))
	})

	t.Run("denied original target is still skipped", func(t *testing.T) {
		cache := hosterrorscache.New(30, hosterrorscache.DefaultMaxHostsCount, nil)
		request := &httpprotocol.Request{
			ID:     "denied-original-target",
			Method: methodGet(),
			Path:   []string{"{{BaseURL}}/ok", "{{BaseURL}}/also-ok"},
		}
		compileWithRealCache(t, request, cache)

		target := "http://" + deniedRedirectHost
		events, err := executeSkippable(request, target)

		require.Error(t, err)
		require.NotErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
		require.Contains(t, err.Error(), "/ok")
		require.NotContains(t, err.Error(), "/also-ok", "second request must be skipped once target is marked")
		require.Zero(t, events)
		require.True(t, cache.Check("http", contextargs.NewWithInput(t.Context(), target)))

		next := &httpprotocol.Request{
			ID:     "denied-original-target-next",
			Method: methodGet(),
			Path:   []string{"{{BaseURL}}/ok"},
		}
		compileWithRealCache(t, next, cache)

		events, err = executeSkippable(next, target)
		require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
		require.Zero(t, events)
	})

	t.Run("successful followed redirect resets prior redirect failure", func(t *testing.T) {
		dest, destHits := serverCountingHits(t)
		origin := redirectServer(t, dest.URL+"/ok")

		cache := hosterrorscache.New(2, hosterrorscache.DefaultMaxHostsCount, nil)
		destCtx := contextargs.NewWithInput(t.Context(), dest.URL)
		timeoutErr := errkit.New("i/o timeout").SetKind(errkit.ErrKindNetworkTemporary)

		// Simulate an earlier transient failure recorded against the redirect destination.
		cache.MarkFailedOrRemove("http", destCtx, timeoutErr)

		request := &httpprotocol.Request{
			ID:           "redirect-success-resets-dest",
			Method:       methodGet(),
			Path:         []string{"{{BaseURL}}/admin"},
			Redirects:    true,
			MaxRedirects: 2,
			Operators:    status200,
		}
		compileWithRealCache(t, request, cache)

		var matched atomic.Int32
		err := request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), origin.URL),
			make(output.InternalEvent), make(output.InternalEvent),
			func(event *output.InternalWrappedEvent) {
				if event.HasResults() {
					matched.Add(1)
				}
			})
		require.NoError(t, err)
		require.EqualValues(t, 1, destHits.Load())
		require.EqualValues(t, 1, matched.Load())

		// A single subsequent failure must not reach MaxHostError (2) because the
		// successful followed redirect cleared the destination's prior failure count.
		cache.MarkFailedOrRemove("http", destCtx, timeoutErr)
		require.False(t, cache.Check("http", destCtx))
	})

	t.Run("cached redirect hop does not clear prior failure on uncontacted host", func(t *testing.T) {
		var cHits atomic.Int32
		serverC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			cHits.Add(1)
			w.Header().Set("Cache-Control", "no-store")
			_, _ = fmt.Fprint(w, skipOK)
		}))
		t.Cleanup(serverC.Close)

		var bHits atomic.Int32
		serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bHits.Add(1)
			w.Header().Set("Cache-Control", "max-age=60")
			http.Redirect(w, r, serverC.URL+"/ok", http.StatusFound)
		}))
		t.Cleanup(serverB.Close)

		serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, serverB.URL+"/hop", http.StatusFound)
		}))
		t.Cleanup(serverA.Close)

		options := testutils.DefaultOptions.Copy()
		options.SetExecutionID(t.Name())
		options.EnableHTTPCache = true
		testutils.Init(options)
		t.Cleanup(func() { testutils.Cleanup(options) })

		cache := hosterrorscache.New(2, hosterrorscache.DefaultMaxHostsCount, nil)
		request := &httpprotocol.Request{
			ID:           "redirect-mixed-cached-live",
			Method:       methodGet(),
			Path:         []string{"{{BaseURL}}/start"},
			Redirects:    true,
			MaxRedirects: 3,
			Operators:    status200,
		}
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   request.ID,
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: skipTestName},
		})
		t.Cleanup(executerOpts.RateLimiter.Stop)
		executerOpts.ProtocolType = templateTypes.HTTPProtocol
		executerOpts.HostErrorsCache = cache
		require.NoError(t, request.Compile(executerOpts))

		// First request primes the HTTP cache for serverB's 302 redirect.
		_, err := executeSkippable(request, serverA.URL)
		require.NoError(t, err)
		require.EqualValues(t, 1, bHits.Load())
		require.EqualValues(t, 1, cHits.Load())

		// Record one transient failure against both B and C.
		ctxB := contextargs.NewWithInput(t.Context(), serverB.URL)
		ctxC := contextargs.NewWithInput(t.Context(), serverC.URL)
		timeoutErr := errkit.New("i/o timeout").SetKind(errkit.ErrKindNetworkTemporary)
		cache.MarkFailedOrRemove("http", ctxB, timeoutErr)
		cache.MarkFailedOrRemove("http", ctxC, timeoutErr)

		// Second request gets A (live) -> B (cached 302) -> C (live 200).
		_, err = executeSkippable(request, serverA.URL)
		require.NoError(t, err)
		require.EqualValues(t, 1, bHits.Load(), "serverB must be served from HTTP cache")
		require.EqualValues(t, 2, cHits.Load(), "serverC must be contacted live")

		// A single subsequent failure must clear-skip check differently:
		// C was contacted live so its count reset; B was cached so its count kept accumulating.
		cache.MarkFailedOrRemove("http", ctxB, timeoutErr)
		cache.MarkFailedOrRemove("http", ctxC, timeoutErr)
		require.True(t, cache.Check("http", ctxB), "cached hop B must retain its prior failure count")
		require.False(t, cache.Check("http", ctxC), "live hop C must have its prior failure count cleared")
	})
}

// A request that passed the host errors check before waiting for an endpoint
// slot is checked again right after admission. Once the address turns
// unresponsive it is not sent, the slot goes back, and the skip counts as one
// processed request, not an error or a host result.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestPostAdmissionUnresponsiveSkip(t *testing.T) {
	server, received := serverCountingHits(t)
	cache := newDownHostErrorsCache(false)
	cache.downAfter = 2
	limiter := hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})
	request := &httpprotocol.Request{
		ID: "post-admission-skip", Method: methodGet(), Path: []string{skipPathA},
	}
	progress := compileWithHostLimit(t, request, cache, limiter)

	endpoint := server.Listener.Addr().String()
	held, err := limiter.Acquire(context.Background(), endpoint)
	require.NoError(t, err)
	t.Cleanup(func() { held.Release(hostlimit.Outcome{}) })

	var events atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(
			contextargs.NewWithInput(context.Background(), server.URL),
			make(output.InternalEvent), make(output.InternalEvent),
			func(*output.InternalWrappedEvent) { events.Add(1) })
	}()

	require.Eventually(t, func() bool { return cache.checks.Load() >= 2 }, time.Second, time.Millisecond,
		"request did not reach admission")
	held.Release(hostlimit.Outcome{})

	select {
	case err := <-done:
		require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	case <-time.After(5 * time.Second):
		t.Fatal("request did not return after admission")
	}
	require.Zero(t, events.Load())
	require.Zero(t, received.Load(), "the request must not be sent")
	require.EqualValues(t, 1, progress.requests.Load())
	require.Zero(t, progress.errors.Load())
	require.Zero(t, cache.recorded.Load(), "a skip is not a host result")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ticket, err := limiter.Acquire(ctx, endpoint)
	require.NoError(t, err, "the admission slot must be released")
	ticket.Release(hostlimit.Outcome{})
}

// Unsafe race copies leave together even when the block is larger than the
// endpoint limit, so they do not queue behind each other.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestUnsafeRaceRequestsBypassEndpointAdmission(t *testing.T) {
	const copies = 4

	arrived := make(chan struct{}, copies)
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseOnce)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-release
		_, _ = fmt.Fprint(w, skipOK)
	}))
	t.Cleanup(server.Close)

	limiter := hostlimit.New(hostlimit.Config{Initial: 2, Min: 2, Max: 2})
	request := &httpprotocol.Request{
		ID: "unsafe-race-admission", Unsafe: true, Race: true, RaceNumberRequests: copies,
		Raw: []string{"GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"},
	}
	compileWithHostLimit(t, request, newDownHostErrorsCache(false), limiter)

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(
			contextargs.NewWithInput(context.Background(), server.URL),
			make(output.InternalEvent), make(output.InternalEvent),
			func(*output.InternalWrappedEvent) {})
	}()

	for i := 0; i < copies; i++ {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d unsafe race copies reached the server", i, copies)
		}
	}
	releaseOnce()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the unsafe race block did not return")
	}
}

// A first match cancels a worker queued on a full endpoint, and its request is
// not sent once the slot frees.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestStopAtFirstMatchCancelsQueuedEndpointWaiter(t *testing.T) {
	serverA, receivedA := serverCountingHits(t)
	endpointA := serverA.Listener.Addr().String()

	aReady := make(chan struct{})
	var aChecks atomic.Int32
	var readyOnce sync.Once
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-aReady:
		case <-time.After(5 * time.Second):
		}
		time.Sleep(100 * time.Millisecond)
		_, _ = fmt.Fprint(w, skipOK)
	}))
	t.Cleanup(serverB.Close)

	cache := newDownHostErrorsCache(false)
	cache.onCheck = func(address string) {
		if address != endpointA {
			return
		}
		if aChecks.Add(1) == 5 {
			readyOnce.Do(func() { close(aReady) })
		}
	}

	limiter := hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})
	held, err := limiter.Acquire(context.Background(), endpointA)
	require.NoError(t, err)
	t.Cleanup(func() { held.Release(hostlimit.Outcome{}) })

	request := &httpprotocol.Request{
		ID:       "stop-cancels-queued-endpoint-waiter",
		Method:   methodGet(),
		Path:     []string{"{{target}}"},
		Threads:  2,
		Payloads: map[string]any{"target": []string{"http://" + endpointA + "/", serverB.URL + "/"}},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{skipOK},
			}},
		},
		StopAtFirstMatch: true,
	}
	compileWithHostLimit(t, request, cache, limiter)
	// One worker must queue on the full endpoint while the other reaches the match.
	disableLowMemoryWarning(t)

	matched := make(chan struct{}, 1)
	var matches atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(
			contextargs.NewWithInput(context.Background(), serverB.URL),
			make(output.InternalEvent), make(output.InternalEvent),
			func(event *output.InternalWrappedEvent) {
				if event.OperatorsResult != nil && event.OperatorsResult.Matched {
					if matches.Add(1) == 1 {
						matched <- struct{}{}
					}
				}
			})
	}()

	select {
	case <-matched:
	case <-time.After(5 * time.Second):
		t.Fatal("the first request did not match")
	}
	time.Sleep(100 * time.Millisecond)
	held.Release(hostlimit.Outcome{})

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the block did not return after the first match")
	}
	require.Equal(t, int32(1), matches.Load())
	require.Zero(t, receivedA.Load(), "a queued request cancelled by the first match must not be sent")
}
