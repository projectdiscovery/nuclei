//go:build linux || darwin

package code

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// recordingInteractsh keeps the registrations a request makes, and hands
// everything else to the client it wraps.
type recordingInteractsh struct {
	interactsh.IClient

	mu       sync.Mutex
	urls     []string
	requests []*interactsh.RequestData
}

func (r *recordingInteractsh) RequestEvent(urls []string, data *interactsh.RequestData) {
	r.mu.Lock()
	r.urls = append(r.urls, urls...)
	r.requests = append(r.requests, data)
	r.mu.Unlock()
	r.IClient.RequestEvent(urls, data)
}

// a code template that proves a finding through an out-of-band callback has its
// request registered even when the script outlives the execution deadline: the
// interaction arrives after the run has ended, and it has to find the target it
// belongs to. The event carries no response, so nothing is matched against a run
// that never finished.
func TestCodeProtocolRegistersInteractshForATimedOutRun(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.SetTimeouts(&types.Timeouts{CodeExecutionTimeout: 100 * time.Millisecond})
	options.InteractionsCoolDownPeriod = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request, info := newTestRequest(t, []string{"sh"}, "sleep 5")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.Variables = variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	executerOpts.Variables.Set("callback", "{{interactsh-url}}")

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })

	recorder := &recordingInteractsh{IClient: client}
	executerOpts.Interactsh = recorder
	require.NoError(t, request.Compile(executerOpts))

	var gotEvent output.InternalEvent
	err = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ""), nil, nil,
		func(event *output.InternalWrappedEvent) { gotEvent = event.InternalEvent })
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Empty(t, gotEvent, "a run that never finished must not report a result")

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.NotEmpty(t, recorder.urls, "the timed-out run did not register its interactsh url")
	require.Len(t, recorder.requests, 1)
	require.NotContains(t, recorder.requests[0].Event.InternalEvent, "response",
		"the registered event carries a response for a run that never finished")

	// a late interaction is matched against the registered event: a matcher on
	// the interaction still fires, one that needs the output never does, even
	// when negated
	late := map[string]interface{}{"interactsh_protocol": "dns"}
	for k, v := range recorder.requests[0].Event.InternalEvent {
		late[k] = v
	}
	newDSL := func(expr string, negative bool) *matchers.Matcher {
		m := &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher}, DSL: []string{expr}, Negative: negative}
		require.NoError(t, m.CompileMatchers())
		return m
	}
	matched, _ := recorder.requests[0].MatchFunc(late, newDSL(`contains(interactsh_protocol, "dns")`, false))
	require.True(t, matched, "a late interaction is no longer attributed to the stopped run")
	matched, _ = recorder.requests[0].MatchFunc(late, newDSL("len(response) == 0", true))
	require.False(t, matched, "a negative matcher on the output matched a run whose output was never read")
	// the same holds for every other key the stopped run does not have
	for _, expr := range []string{`contains(stderr, "x")`, `contains(code_response, "x")`} {
		matched, _ = recorder.requests[0].MatchFunc(late, newDSL(expr, true))
		require.False(t, matched, "a negative matcher on %s matched a run that has no such key", expr)
		matched, _ = recorder.requests[0].MatchFunc(late, newDSL(expr, false))
		require.False(t, matched, "a matcher on %s matched a run that has no such key", expr)
	}

	// several expressions: with or, the expression that can be read still decides
	// and a late interaction matches; with and, or with a negation, one expression
	// that cannot be read leaves no match
	multi := func(condition string, negative bool, exprs ...string) *matchers.Matcher {
		m := &matchers.Matcher{Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher}, DSL: exprs, Condition: condition, Negative: negative}
		require.NoError(t, m.CompileMatchers())
		return m
	}
	unreadable, readable, wrong := `contains(stderr, "x")`, `contains(interactsh_protocol, "dns")`, `contains(interactsh_protocol, "http")`
	for _, order := range [][]string{{unreadable, readable}, {readable, unreadable}} {
		matched, _ = recorder.requests[0].MatchFunc(late, multi("or", false, order...))
		require.True(t, matched, "an or matcher did not fire on the late interaction with %v", order)
		matched, _ = recorder.requests[0].MatchFunc(late, multi("and", false, order...))
		require.False(t, matched, "an and matcher fired with an expression that cannot be read: %v", order)
		matched, _ = recorder.requests[0].MatchFunc(late, multi("or", true, order...))
		require.False(t, matched, "a negative or matcher fired with an expression that cannot be read: %v", order)
	}
	matched, _ = recorder.requests[0].MatchFunc(late, multi("or", false, unreadable, wrong))
	require.False(t, matched, "an or matcher fired although the readable expression is false")
	matched, _ = recorder.requests[0].MatchFunc(late, multi("or", false, unreadable, "len(response) == 0"))
	require.False(t, matched, "an or matcher fired with nothing it can read")

	// an expression that cannot be evaluated, such as a comparison between a
	// string and a number, has nothing to read either, and a negation must not
	// turn that into a match
	matched, _ = recorder.requests[0].MatchFunc(late, newDSL(`interactsh_protocol > 0`, true))
	require.False(t, matched, "a negative matcher matched an expression that cannot be evaluated")

	// the evaluator's short circuit decides: the first operand answers without
	// the key the run does not have, so the expression is readable
	matched, _ = recorder.requests[0].MatchFunc(late, newDSL(`interactsh_protocol == "dns" || stderr == "x"`, false))
	require.True(t, matched, "an expression whose short circuit decides was discarded for a key the run does not have")
	matched, _ = recorder.requests[0].MatchFunc(late, newDSL(`interactsh_protocol == "http" && stderr == "x"`, true))
	require.True(t, matched, "a negative matcher did not match an expression that evaluates to false")
}

// a run the scan itself stopped registers nothing: there is no interaction to
// wait for
func TestCodeProtocolDoesNotRegisterInteractshForACancelledScan(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.InteractionsCoolDownPeriod = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request, info := newTestRequest(t, []string{"sh"}, "sleep 5")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.Variables = variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	executerOpts.Variables.Set("callback", "{{interactsh-url}}")

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })

	recorder := &recordingInteractsh{IClient: client}
	executerOpts.Interactsh = recorder
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = request.ExecuteWithResults(contextargs.NewWithInput(ctx, ""), nil, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorIs(t, err, context.Canceled)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Empty(t, recorder.urls, "a cancelled scan registered an interactsh request")
}

// capturingWriter keeps what the logger writes, so a test can read a dump the
// way an author running with -debug sees it.
type capturingWriter struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (w *capturingWriter) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	w.buf.Write(data)
	w.mu.Unlock()
}

func (w *capturingWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// a template author debugging a script that times out still sees the source and
// the variables: the dump comes before the deadline is reported
func TestCodeProtocolDumpsTheSourceOfATimedOutRun(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.DebugRequests = true
	options.SetTimeouts(&types.Timeouts{CodeExecutionTimeout: 100 * time.Millisecond})
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	writer := &capturingWriter{}
	previous := gologger.DefaultLogger
	logger := &gologger.Logger{}
	logger.SetMaxLevel(levels.LevelDebug)
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(writer)
	gologger.DefaultLogger = logger
	t.Cleanup(func() { gologger.DefaultLogger = previous })

	request, info := newTestRequest(t, []string{"sh"}, "sleep 5")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ""), nil, nil,
		func(*output.InternalWrappedEvent) {})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Contains(t, writer.String(), "Dumped Executed Source Code", "the source of a timed-out run was not dumped")
	require.Contains(t, writer.String(), "sleep 5")
}

// the event of an unfinished run carries no response even when a template
// variable is named response: a matcher must not read a variable as the run's
// own answer
func TestCodeProtocolTimedOutRunCarriesNoResponseKey(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.InteractionsCoolDownPeriod = 0
	options.SetTimeouts(&types.Timeouts{CodeExecutionTimeout: 100 * time.Millisecond})
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request, info := newTestRequest(t, []string{"sh"}, "sleep 5")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.Variables = variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(2),
	}
	executerOpts.Variables.Set("callback", "{{interactsh-url}}")
	executerOpts.Variables.Set("response", "marker")

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })

	recorder := &recordingInteractsh{IClient: client}
	executerOpts.Interactsh = recorder
	require.NoError(t, request.Compile(executerOpts))

	err = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ""), nil, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorIs(t, err, context.DeadlineExceeded)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.requests, 1)
	require.NotContains(t, recorder.requests[0].Event.InternalEvent, "response",
		"a variable named response stood in for the answer of a run that never finished")
}
