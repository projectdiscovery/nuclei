package interactsh

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"

	"errors"

	"github.com/logrusorgru/aurora/v4"
	serverint "github.com/projectdiscovery/interactsh/pkg/server"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/frequency"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type requestRoutingWriter struct {
	writes atomic.Int32
}

func (*requestRoutingWriter) Close() {}
func (*requestRoutingWriter) Colorizer() *aurora.Aurora {
	return aurora.New(aurora.WithColors(false))
}
func (w *requestRoutingWriter) Write(*output.ResultEvent) error {
	w.writes.Add(1)
	return nil
}
func (*requestRoutingWriter) WriteFailure(*output.InternalWrappedEvent) error { return nil }
func (*requestRoutingWriter) Request(string, string, string, error)           {}
func (*requestRoutingWriter) RequestStatsLog(string, string)                  {}
func (*requestRoutingWriter) WriteStoreDebugData(string, string, string, string) {
}
func (w *requestRoutingWriter) ResultCount() int { return int(w.writes.Load()) }

type requestRoutingProgress struct{}

func (*requestRoutingProgress) Stop()                           {}
func (*requestRoutingProgress) Init(int64, int, int64)          {}
func (*requestRoutingProgress) AddToTotal(int64)                {}
func (*requestRoutingProgress) IncrementRequests()              {}
func (*requestRoutingProgress) SetRequests(uint64)              {}
func (*requestRoutingProgress) IncrementMatched()               {}
func (*requestRoutingProgress) IncrementErrorsBy(int64)         {}
func (*requestRoutingProgress) IncrementFailedRequestsBy(int64) {}

func TestProcessInteractionRoutesResultToRequestWriter(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	baseWriter := &requestRoutingWriter{}
	requestWriter := &requestRoutingWriter{}

	client := &Client{options: DefaultOptions(baseWriter, nil, &requestRoutingProgress{})}
	client.initializeCaches()
	data := &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{
			templateIdAttribute: "scoped-oob",
			"host":              "example.com",
		}},
		Operators: op,
		MatchFunc: func(_ map[string]interface{}, _ *matchers.Matcher) (bool, []string) {
			return true, []string{"dns"}
		},
		ExtractFunc: func(map[string]interface{}, *extractors.Extractor) map[string]struct{} { return nil },
		MakeResultFunc: func(*output.InternalWrappedEvent) []*output.ResultEvent {
			return []*output.ResultEvent{{TemplateID: "scoped-oob", MatcherStatus: true}}
		},
		Output:   requestWriter,
		Progress: &requestRoutingProgress{},
	}

	matched := client.processInteractionForRequest(&serverint.Interaction{
		Protocol:      "dns",
		RawRequest:    "request",
		RawResponse:   "response",
		RemoteAddress: "127.0.0.1",
	}, data, true)

	require.True(t, matched)
	require.Equal(t, 1, requestWriter.ResultCount())
	require.Zero(t, baseWriter.ResultCount(), "a shared client must not route a delayed result to its base writer")
}

func TestProcessInteractionWithFrequencyTrackerAndNonFuzzRequest(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	resultWriter := &requestRoutingWriter{}
	options := DefaultOptions(resultWriter, nil, &requestRoutingProgress{})
	options.FuzzParamsFrequency = frequency.New(10, 2)
	client := &Client{options: options}
	client.initializeCaches()
	data := &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{
			templateIdAttribute: "non-fuzz-oob",
			"host":              "example.com",
		}},
		Operators: op,
		MatchFunc: func(_ map[string]interface{}, _ *matchers.Matcher) (bool, []string) {
			return true, []string{"dns"}
		},
		ExtractFunc: func(map[string]interface{}, *extractors.Extractor) map[string]struct{} { return nil },
		MakeResultFunc: func(*output.InternalWrappedEvent) []*output.ResultEvent {
			return []*output.ResultEvent{{TemplateID: "non-fuzz-oob", MatcherStatus: true}}
		},
	}

	matched := client.processInteractionForRequest(&serverint.Interaction{Protocol: "dns"}, data, true)

	require.True(t, matched)
	require.Equal(t, 1, resultWriter.ResultCount())
}

func TestRequestScopeRemovesOnlyItsRegistrations(t *testing.T) {
	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")

	first := client.NewRequestScope()
	second := client.NewRequestScope()
	newData := func(scope *RequestScope) *RequestData {
		return &RequestData{
			Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
			Scope: scope,
		}
	}
	client.RequestEvent([]string{"first.oast.test"}, newData(first))
	client.RequestEvent([]string{"second.oast.test"}, newData(second))
	require.True(t, client.requests.Has("first"))
	require.True(t, client.requests.Has("second"))

	first.Close()
	require.False(t, client.requests.Has("first"))
	require.True(t, client.requests.Has("second"), "closing one execution must not purge another execution")

	second.Close()
	require.False(t, client.requests.Has("second"))
}

func TestClosedRequestScopeRejectsNewRegistrations(t *testing.T) {
	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")

	scope := client.NewRequestScope()
	scope.Close()
	client.RequestEvent([]string{"late.oast.test"}, &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}},
		Scope: scope,
	})

	require.False(t, client.requests.Has("late"))
}

func TestRequestScopeCloseWaitsForInFlightCallback(t *testing.T) {
	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	client, err := New(options)
	require.NoError(t, err)

	scope := client.NewRequestScope()
	require.True(t, scope.beginCallback())

	closed := make(chan struct{})
	go func() {
		scope.Close()
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("scope closed before its admitted callback completed")
	case <-time.After(25 * time.Millisecond):
	}

	scope.endCallback()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("scope did not close after its admitted callback completed")
	}
	require.False(t, scope.beginCallback(), "a closed scope must reject later callbacks")
}

func TestRequestEventDropsExpiredRegistrations(t *testing.T) {
	options := DefaultOptions(nil, nil, nil)
	options.Eviction = time.Millisecond
	options.PollDuration = time.Millisecond
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")

	client.RequestEvent([]string{"stale.oast.test"}, newTestRequestData())
	require.ElementsMatch(t, []string{"stale"}, client.requests.Keys(false))

	time.Sleep(10 * time.Millisecond)
	client.RequestEvent([]string{"fresh.oast.test"}, newTestRequestData())

	require.ElementsMatch(t, []string{"fresh"}, client.requests.Keys(false),
		"a registration past its eviction can no longer match and must not stay cached")
}

func TestRequestEventKeepsLiveRegistrations(t *testing.T) {
	options := DefaultOptions(nil, nil, nil)
	options.PollDuration = time.Millisecond
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")

	client.RequestEvent([]string{"first.oast.test"}, newTestRequestData())
	time.Sleep(10 * time.Millisecond)
	client.RequestEvent([]string{"second.oast.test"}, newTestRequestData())

	require.ElementsMatch(t, []string{"first", "second"}, client.requests.Keys(false))
}

func newTestRequestData() *RequestData {
	return &RequestData{Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{}}}
}

func TestHasMarkersDoesNotTreatPipeAsEncodedBrace(t *testing.T) {
	require.True(t, HasMarkers("{{interactsh-url}}"))
	require.True(t, HasMarkers("%7B%7Binteractsh-url%7D%7D"))
	require.False(t, HasMarkers("%7|%7|interactsh-url%7|%7|"))
}

func TestHasMarkersDetectsInteractshSNIAnnotation(t *testing.T) {
	require.True(t, HasMarkers("@tls-sni: interactsh-url\nGET / HTTP/1.1"))
	require.True(t, HasMarkers("  @tls-sni: https://interactsh-url  \nGET / HTTP/1.1"))
	require.False(t, HasMarkers("@tls-sni: request.host\nGET / HTTP/1.1"))
}

func TestNilClientURLReturnsInitializationError(t *testing.T) {
	var client *Client
	_, err := client.URL()
	require.ErrorIs(t, err, ErrInteractshClientNotInitialized)
}

func TestHasMarkersDoesNotTreatMixedRawEncodedBracesAsMarker(t *testing.T) {
	items := []string{
		"%7B{interactsh-url}}",
		"{{interactsh-url}%7D",
		"%7B%7Binteractsh-url}}",
		"{{interactsh-url%7D%7D",
	}

	for _, item := range items {
		t.Run(item, func(t *testing.T) {
			require.False(t, HasMarkers(item))
		})
	}
}

func TestProcessInteractionForRequestConcurrentEventUpdate(t *testing.T) {
	const (
		keyCount        = 4096
		expressionCount = 256
		mutationCount   = keyCount * 200
	)

	eventData := make(output.InternalEvent, keyCount+2)
	eventData[templateIdAttribute] = "test-template"
	eventData["host"] = "example.com"

	var expressionBuilder strings.Builder
	for i := 0; i < keyCount; i++ {
		key := fmt.Sprintf("key%d", i)
		eventData[key] = fmt.Sprintf("value%d", i)
		if i < expressionCount {
			expressionBuilder.WriteString("{{")
			expressionBuilder.WriteString(key)
			expressionBuilder.WriteString("}}")
		}
	}

	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{expressionBuilder.String()},
	}
	op := &operators.Operators{
		Matchers:          []*matchers.Matcher{matcher},
		MatchersCondition: "or",
	}
	require.NoError(t, op.Compile())

	var startWriter sync.Once
	writerStarted := make(chan struct{})
	requestData := &RequestData{
		Event:     &output.InternalWrappedEvent{InternalEvent: eventData},
		Operators: op,
		MatchFunc: func(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
			startWriter.Do(func() {
				close(writerStarted)
			})
			runtime.Gosched()
			return matcher.MatchWords("not-present-in-corpus", data)
		},
		ExtractFunc: func(map[string]interface{}, *extractors.Extractor) map[string]struct{} {
			return nil
		},
	}

	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		<-writerStarted
		for i := 0; i < mutationCount; i++ {
			key := fmt.Sprintf("key%d", i%keyCount)
			requestData.Event.Lock()
			requestData.Event.InternalEvent[key] = fmt.Sprintf("mutated-%d", i)
			if i%17 == 0 {
				delete(requestData.Event.InternalEvent, key)
				requestData.Event.InternalEvent[key] = fmt.Sprintf("mutated-%d", i)
			}
			requestData.Event.Unlock()
		}
	}()

	client := &Client{options: &Options{}}
	matched := client.processInteractionForRequest(&serverint.Interaction{
		Protocol:      "dns",
		RawRequest:    "request",
		RawResponse:   "response",
		RemoteAddress: "127.0.0.1",
	}, requestData, true)
	writerWG.Wait()

	require.False(t, matched)
}

func TestClientDefersCachesUntilInteractshUse(t *testing.T) {
	client, err := New(DefaultOptions(nil, nil, nil))
	require.NoError(t, err)

	require.Nil(t, client.requests)
	require.Nil(t, client.interactions)
	require.Nil(t, client.matchedTemplates)
	require.Nil(t, client.interactshURLs)

	require.False(t, client.Close())
	require.Nil(t, client.requests)
	require.Nil(t, client.interactions)
	require.Nil(t, client.matchedTemplates)
	require.Nil(t, client.interactshURLs)
}

func TestClientInitializesCachesOnceConcurrently(t *testing.T) {
	client, err := New(DefaultOptions(nil, nil, nil))
	require.NoError(t, err)

	const callers = 32
	var waitGroup sync.WaitGroup
	waitGroup.Add(callers)
	for range callers {
		go func() {
			defer waitGroup.Done()
			client.initializeCaches()
		}()
	}
	waitGroup.Wait()

	require.NotNil(t, client.requests)
	require.NotNil(t, client.interactions)
	require.NotNil(t, client.matchedTemplates)
	require.NotNil(t, client.interactshURLs)
}

func TestClientNilReceiver(t *testing.T) {
	var client *Client
	var iClient IClient = client
	if res := iClient.Close(); res != false {
		t.Fatal("Close() on a nil receiver returned true, want false")
	}
}

func TestNotifyInteractionSkipsUnmatched(t *testing.T) {
	client := &Client{}
	var got *RequestData
	client.SetInteractionCallback(func(_ *serverint.Interaction, found *RequestData) {
		got = found
	})

	client.notifyInteraction(&serverint.Interaction{UniqueID: "missing"}, nil, errors.New("not found"))
	if got != nil {
		t.Fatal("callback ran for an unmatched interaction")
	}

	request := &RequestData{}
	client.notifyInteraction(&serverint.Interaction{UniqueID: "known"}, request, nil)
	if got != request {
		t.Fatal("callback did not receive the matched request")
	}
}

// An interaction can reach the poller before the request that used its URL is
// registered: a server answers a DNS callback while the request that carries
// the URL is still in flight. RequestEvent drains that interaction, but the URL
// still has to stay registered, or every interaction that follows it is
// buffered with nothing left to read it.
func TestRequestEventKeepsTheURLAfterDrainingAnEarlyInteraction(t *testing.T) {
	options := DefaultOptions(nil, nil, nil)
	options.PollDuration = time.Millisecond
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	// the poller buffers an interaction for an id that no request registered
	early := &serverint.Interaction{UniqueID: "early", Protocol: "dns"}
	require.NoError(t, client.interactions.SetWithExpire("early", []*serverint.Interaction{early}, time.Minute))

	client.RequestEvent([]string{"early.oast.test"}, newTestRequestData())

	require.ElementsMatch(t, []string{"early"}, client.requests.Keys(false),
		"a URL whose first interaction arrived before it was registered must still be registered, or the interactions that follow it are buffered and never correlated")
	require.True(t, client.interactions.Has("early"),
		"an unmatched buffered interaction must stay queued: a request registered again with more of its response has to be able to match it")
}

// A callback that reaches a registered request and does not match it must stay
// queued, the same way one that arrives before any registration is. The URL is
// registered again for each request of a template whose condition spans several
// of them, and a callback the first of those cannot match is what the second is
// waiting for.
func TestUnmatchedLiveInteractionStaysBuffered(t *testing.T) {
	client, err := New(DefaultOptions(nil, nil, nil))
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	client.RequestEvent([]string{"live.oast.test"}, newTestRequestData())
	require.True(t, client.requests.Has("live"), "the URL is registered")

	client.handleInteraction(&serverint.Interaction{UniqueID: "live", Protocol: "dns"})

	require.True(t, client.interactions.Has("live"),
		"a live callback that matched no request is kept for the registration that follows")
}

// A buffered interaction is drained again by every registration of the same URL.
// Counting its failure each time would push a fuzzing parameter toward the
// threshold once per registration, so a replayed callback does not count.
func TestReplayedInteractionDoesNotCountAFuzzFailureAgain(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"smtp"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	options := DefaultOptions(nil, nil, nil)
	options.FuzzParamsFrequency = frequency.New(10, 1)
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	request, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/?a=1", nil)
	require.NoError(t, err)
	data := newTestRequestData()
	data.Operators = op
	data.MatchFunc = func(map[string]interface{}, *matchers.Matcher) (bool, []string) { return false, nil }
	data.ExtractFunc = func(map[string]interface{}, *extractors.Extractor) map[string]struct{} {
		return nil
	}
	data.Parameter = "a"
	data.Request = request

	client.bufferInteraction(&serverint.Interaction{UniqueID: "buf", Protocol: "dns"})

	client.RequestEvent([]string{"buf.oast.test"}, data)
	client.RequestEvent([]string{"buf.oast.test"}, data)

	require.False(t, options.FuzzParamsFrequency.IsParameterFrequent("a", request.String(), op.TemplateID),
		"a replayed callback must not count its failure again, once per registration")
}

// A URL can hold several buffered callbacks. When one of them matches, only that
// one is done: an earlier callback that matched nothing is still what a later
// registration of the same URL waits for.
func TestALiveMatchKeepsTheOtherBufferedInteractions(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	client, err := New(DefaultOptions(nil, nil, nil))
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	data := newTestRequestData()
	data.Operators = op
	// only the dns callback matches, the http one before it does not
	data.MatchFunc = func(event map[string]interface{}, _ *matchers.Matcher) (bool, []string) {
		return event["interactsh_protocol"] == "dns", nil
	}
	data.ExtractFunc = func(map[string]interface{}, *extractors.Extractor) map[string]struct{} {
		return nil
	}
	data.MakeResultFunc = func(*output.InternalWrappedEvent) []*output.ResultEvent { return nil }

	client.bufferInteraction(&serverint.Interaction{UniqueID: "multi", Protocol: "http"})
	client.bufferInteraction(&serverint.Interaction{UniqueID: "multi", Protocol: "dns"})

	client.RequestEvent([]string{"multi.oast.test"}, data)

	interactions, err := client.interactions.Get("multi")
	require.NoError(t, err)
	require.Len(t, interactions, 1, "only the callback that matched is done")
	require.Equal(t, "http", interactions[0].Protocol, "the callback that matched nothing is still queued")
}

// A buffered interaction that matches during replay is handled, but the URL
// still has to be registered: later interactions for the same URL, like an HTTP
// callback that follows an early DNS one, are correlated with this request.
func TestRequestEventKeepsTheURLAfterMatchedEarlyInteraction(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	client, err := New(DefaultOptions(nil, nil, nil))
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	data := newTestRequestData()
	data.Operators = op
	data.MatchFunc = func(event map[string]interface{}, _ *matchers.Matcher) (bool, []string) {
		return event["interactsh_protocol"] == "dns", nil
	}
	data.ExtractFunc = func(map[string]interface{}, *extractors.Extractor) map[string]struct{} { return nil }
	data.MakeResultFunc = func(*output.InternalWrappedEvent) []*output.ResultEvent { return nil }

	client.bufferInteraction(&serverint.Interaction{UniqueID: "matched", Protocol: "dns"})

	client.RequestEvent([]string{"matched.oast.test"}, data)

	require.True(t, client.requests.Has("matched"),
		"a URL whose early interaction matched must still be registered for the interactions that follow")
	require.False(t, client.interactions.Has("matched"),
		"the callback that matched is consumed")
}

// A callback that reaches the poller while a buffered replay is running is
// appended to the same buffer. The replay must not overwrite it with its stale
// snapshot when it drops the callback that matched.
func TestBufferedReplayKeepsConcurrentCallback(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	client, err := New(DefaultOptions(nil, nil, nil))
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	data := newTestRequestData()
	data.Operators = op
	data.MatchFunc = func(event map[string]interface{}, _ *matchers.Matcher) (bool, []string) {
		if event["interactsh_protocol"] == "dns" {
			once.Do(func() { close(started) })
			<-release
		}
		return event["interactsh_protocol"] == "dns", nil
	}
	data.ExtractFunc = func(map[string]interface{}, *extractors.Extractor) map[string]struct{} { return nil }
	data.MakeResultFunc = func(*output.InternalWrappedEvent) []*output.ResultEvent { return nil }

	client.bufferInteraction(&serverint.Interaction{UniqueID: "race", Protocol: "dns"})
	done := make(chan struct{})
	go func() {
		client.RequestEvent([]string{"race.oast.test"}, data)
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("buffered replay did not start")
	}
	client.handleInteraction(&serverint.Interaction{UniqueID: "race", Protocol: "http"})
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("buffered replay did not finish")
	}

	interactions, err := client.interactions.Get("race")
	require.NoError(t, err, "the callback buffered during replay must survive")
	require.Len(t, interactions, 1)
	require.Equal(t, "http", interactions[0].Protocol)
}

// Remaining buffered callbacks keep the buffer's 60 second lifetime instead of
// the request registration eviction, which can be much shorter or longer.
func TestRemainingBufferedInteractionUsesBufferTTL(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	options := DefaultOptions(nil, nil, nil)
	options.Eviction = time.Millisecond
	options.PollDuration = time.Millisecond
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	data := newTestRequestData()
	data.Operators = op
	data.MatchFunc = func(event map[string]interface{}, _ *matchers.Matcher) (bool, []string) {
		return event["interactsh_protocol"] == "dns", nil
	}
	data.ExtractFunc = func(map[string]interface{}, *extractors.Extractor) map[string]struct{} { return nil }
	data.MakeResultFunc = func(*output.InternalWrappedEvent) []*output.ResultEvent { return nil }

	client.bufferInteraction(&serverint.Interaction{UniqueID: "multi", Protocol: "http"})
	client.bufferInteraction(&serverint.Interaction{UniqueID: "multi", Protocol: "dns"})
	client.RequestEvent([]string{"multi.oast.test"}, data)

	time.Sleep(20 * time.Millisecond)
	interactions, err := client.interactions.Get("multi")
	require.NoError(t, err, "the remaining callback must not expire with the request eviction")
	require.Len(t, interactions, 1)
	require.Equal(t, "http", interactions[0].Protocol)
}

// A closed execution rejects the registration on the buffered drain path too.
func TestClosedRequestScopeRejectsRegistrationAfterBufferedDrain(t *testing.T) {
	options := DefaultOptions(nil, nil, nil)
	options.CooldownPeriod = 0
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	scope := client.NewRequestScope()
	client.bufferInteraction(&serverint.Interaction{UniqueID: "closed", Protocol: "dns"})
	scope.Close()

	data := newTestRequestData()
	data.Scope = scope
	client.RequestEvent([]string{"closed.oast.test"}, data)

	require.False(t, client.requests.Has("closed"))
}

// A live unmatched callback still counts as a fuzzing failure, while its later
// replay does not count it again.
func TestLiveUnmatchedInteractionMarksFuzzFailure(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"smtp"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	options := DefaultOptions(nil, nil, nil)
	options.FuzzParamsFrequency = frequency.New(10, 1)
	client, err := New(options)
	require.NoError(t, err)
	client.setHostname("oast.test")
	client.initializeCaches()

	request, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/?a=1", nil)
	require.NoError(t, err)
	data := newTestRequestData()
	data.Operators = op
	data.MatchFunc = func(map[string]interface{}, *matchers.Matcher) (bool, []string) { return false, nil }
	data.ExtractFunc = func(map[string]interface{}, *extractors.Extractor) map[string]struct{} { return nil }
	data.Parameter = "a"
	data.Request = request

	client.RequestEvent([]string{"live.oast.test"}, data)
	client.handleInteraction(&serverint.Interaction{UniqueID: "live", Protocol: "dns"})

	require.True(t, options.FuzzParamsFrequency.IsParameterFrequent("a", request.String(), op.TemplateID),
		"a live unmatched callback must count as a fuzzing failure")
}

// failingResultWriter refuses every result, the way a full disk or a closed
// file does.
type failingResultWriter struct{ requestRoutingWriter }

func (*failingResultWriter) Write(*output.ResultEvent) error {
	return errors.New("could not write output event")
}

// An interaction whose result never reached a sink has to leave its target
// resumable, and the code and network protocols build their request data
// without an Input. The input is only named in the warning, so a request that
// carries none must not be the reason the target is counted as done.
func TestLostInteractionWithoutInputStillReportsTheFailure(t *testing.T) {
	matcher := &matchers.Matcher{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}
	op := &operators.Operators{Matchers: []*matchers.Matcher{matcher}}
	require.NoError(t, op.Compile())

	client := &Client{options: DefaultOptions(&failingResultWriter{}, nil, &requestRoutingProgress{})}
	client.initializeCaches()

	var lost []string
	var owners []*contextargs.InteractionOwner
	client.SetResultNotPersistedHook(func(input string, owner *contextargs.InteractionOwner) {
		lost = append(lost, input)
		owners = append(owners, owner)
	})
	owner := &contextargs.InteractionOwner{ResumeKey: "no-input-oob.yaml", Index: 2}

	data := &RequestData{
		Event: &output.InternalWrappedEvent{InternalEvent: output.InternalEvent{
			templateIdAttribute: "no-input-oob",
		}},
		Operators: op,
		MatchFunc: func(_ map[string]interface{}, _ *matchers.Matcher) (bool, []string) {
			return true, []string{"dns"}
		},
		ExtractFunc: func(map[string]interface{}, *extractors.Extractor) map[string]struct{} { return nil },
		MakeResultFunc: func(*output.InternalWrappedEvent) []*output.ResultEvent {
			return []*output.ResultEvent{{TemplateID: "no-input-oob", MatcherStatus: true}}
		},
		Progress: &requestRoutingProgress{},
		Owner:    owner,
	}

	client.processInteractionForRequest(&serverint.Interaction{Protocol: "dns"}, data, false)

	require.Equal(t, []string{""}, lost, "the failure is reported even when the request carries no input")
	require.Equal(t, []*contextargs.InteractionOwner{owner}, owners, "the resume entry that owns the request is passed on, so the scan reopens that target")
}
