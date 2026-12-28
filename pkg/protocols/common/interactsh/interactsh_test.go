package interactsh

import (
	stderrors "errors"
	"fmt"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"errors"

	"github.com/logrusorgru/aurora/v4"
	serverint "github.com/projectdiscovery/interactsh/pkg/server"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/frequency"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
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
	}, data)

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

	matched := client.processInteractionForRequest(&serverint.Interaction{Protocol: "dns"}, data)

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
	}, requestData)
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

// failingResultWriter refuses every result, the way a full disk or a closed
// file does.
type failingResultWriter struct{ requestRoutingWriter }

func (*failingResultWriter) Write(*output.ResultEvent) error {
	return stderrors.New("could not write output event")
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

	client.processInteractionForRequest(&serverint.Interaction{Protocol: "dns"}, data)

	require.Equal(t, []string{""}, lost, "the failure is reported even when the request carries no input")
	require.Equal(t, []*contextargs.InteractionOwner{owner}, owners, "the resume entry that owns the request is passed on, so the scan reopens that target")
}
