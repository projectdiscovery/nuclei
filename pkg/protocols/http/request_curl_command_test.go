package http

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"moul.io/http2curl"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func curlTestRequest(id, path string, status int) *Request {
	return &Request{
		ID:     id,
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{path},
		Headers: map[string]string{
			"User-Agent":  "nuclei-curl-test",
			"X-Curl-Test": "one",
		},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{status},
			}},
		},
	}
}

func runCurlTestRequest(t *testing.T, request *Request, serverURL string) []*output.InternalWrappedEvent {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: request.ID})
	require.NoError(t, request.Compile(executerOpts))

	var events []*output.InternalWrappedEvent
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), serverURL),
		make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
			events = append(events, event)
		})
	require.NoError(t, err)
	return events
}

// TestCurlCommandNotBuiltForUnmatchedRequest pins that a request that matches
// nothing does not build the curl command a result would carry. A scan sends far
// more requests than it reports, so this is the work the ordering exists to skip.
func TestCurlCommandNotBuiltForUnmatchedRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	request := curlTestRequest("curl-no-match", "{{BaseURL}}/no-match", http.StatusOK)
	curlCommandBuilds.Store(0)
	events := runCurlTestRequest(t, request, server.URL)

	require.Zero(t, curlCommandBuilds.Load(), "an unmatched request must not build a curl command")
	for _, event := range events {
		require.Empty(t, event.Results)
		require.NotContains(t, event.InternalEvent, "curl-command")
	}
}

// TestCurlCommandKeptForInteractshEvent pins that an event a template keeps for
// a later interactsh callback already carries its curl command: that callback
// builds the Result without running the matched-event path.
func TestCurlCommandKeptForInteractshEvent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()

	request := curlTestRequest("curl-interactsh", "{{BaseURL}}/oast", http.StatusOK)
	// Only an interactsh callback can satisfy this template, so the initial
	// response matches nothing and the event is stored for later.
	request.Matchers = []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "interactsh_protocol",
		Words: []string{"dns"},
	}}

	curlCommandBuilds.Store(0)
	events := runCurlTestRequest(t, request, server.URL)

	require.Equal(t, int64(1), curlCommandBuilds.Load(),
		"an event kept for an interactsh callback must carry its curl command")
	found := false
	for _, event := range events {
		require.Empty(t, event.Results, "the initial response must not produce a result")
		if command, ok := event.InternalEvent["curl-command"]; ok {
			require.NotEmpty(t, command)
			found = true
		}
	}
	require.True(t, found, "the stored event must carry curl-command")
}

// TestCurlCommandBuiltForMatchedRequest pins that a matched request still
// reports the command, byte for byte the one the eager path built for the
// request that was sent.
func TestCurlCommandBuiltForMatchedRequest(t *testing.T) {
	var received *http.Request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clone := r.Clone(r.Context())
		received = clone
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()

	request := curlTestRequest("curl-match", "{{BaseURL}}/match", http.StatusOK)
	curlCommandBuilds.Store(0)
	events := runCurlTestRequest(t, request, server.URL)

	require.Equal(t, int64(1), curlCommandBuilds.Load(), "a matched request builds exactly one curl command")

	var result *output.ResultEvent
	for _, event := range events {
		if len(event.Results) > 0 {
			result = event.Results[0]
		}
	}
	require.NotNil(t, result)
	require.NotEmpty(t, result.CURLCommand)

	// The command the eager path built: http2curl over the request that was
	// sent, which is the one the server received.
	require.NotNil(t, received)
	sent, err := http.NewRequest(received.Method, server.URL+received.URL.Path, nil)
	require.NoError(t, err)
	sent.Header = received.Header.Clone()
	// net/http adds Accept-Encoding itself; it is not part of the request
	// nuclei built, so the command the eager path built does not carry it.
	sent.Header.Del("Accept-Encoding")
	// nuclei hands the command the request body it sent, empty here, and
	// http2curl reports a non-nil body as -d ''.
	sent.Body = io.NopCloser(bytes.NewReader(nil))
	command, err := http2curl.GetCurlCommand(sent)
	require.NoError(t, err)
	require.Equal(t, command.String(), result.CURLCommand)
}

// TestCurlCommandBuiltForMatcherThatReadsIt pins that a matcher reading the
// curl command itself sees it: the field is part of the event the operators
// are run against, not only of the one a result is built from, even when the
// template has no interactsh matcher and the request is not clustered.
func TestCurlCommandBuiltForMatcherThatReadsIt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()

	request := curlTestRequest("curl-part", "{{BaseURL}}/curl-part", http.StatusOK)
	// The only thing this template matches on is the command of the request
	// that was sent, which the response alone does not carry.
	request.Matchers = []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "curl-command",
		Words: []string{"X-Curl-Test: one"},
	}}

	curlCommandBuilds.Store(0)
	events := runCurlTestRequest(t, request, server.URL)

	require.Equal(t, int64(1), curlCommandBuilds.Load(),
		"a matcher that reads the command builds it once, before the matchers run")
	var result *output.ResultEvent
	for _, event := range events {
		if len(event.Results) > 0 {
			result = event.Results[0]
		}
	}
	require.NotNil(t, result, "a matcher on curl-command must still match")
	require.Contains(t, result.CURLCommand, "X-Curl-Test: one")
}

// TestCurlCommandReadByExtractor pins the same for an extractor: it reads the
// command from the event before the result is built.
func TestCurlCommandReadByExtractor(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()

	request := curlTestRequest("curl-extract", "{{BaseURL}}/curl-extract", http.StatusOK)
	request.Extractors = []*extractors.Extractor{{
		Name:  "sent-command",
		Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
		Part:  "curl-command",
		Regex: []string{`X-Curl-Test: one`},
	}}

	curlCommandBuilds.Store(0)
	events := runCurlTestRequest(t, request, server.URL)

	require.Equal(t, int64(1), curlCommandBuilds.Load(),
		"an extractor that reads the command builds it once, before the extractors run")
	var result *output.ResultEvent
	for _, event := range events {
		if len(event.Results) > 0 {
			result = event.Results[0]
		}
	}
	require.NotNil(t, result)
	require.Equal(t, []string{"X-Curl-Test: one"}, result.ExtractedResults)
}

// TestCurlCommandRecordedForReplay pins that a recorded event carries the
// command: a replay builds the result from the recorded map and never runs the
// matched-event callback, which is where an ordinary match gets it.
func TestCurlCommandRecordedForReplay(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()

	request := curlTestRequest("curl-record", "{{BaseURL}}/record", http.StatusOK)

	var recorded output.InternalEvent
	previous := eventcreator.SetRecord(func(_ protocols.Request, event output.InternalEvent) {
		recorded = maps.Clone(event)
	})
	t.Cleanup(func() { eventcreator.SetRecord(previous) })

	curlCommandBuilds.Store(0)
	events := runCurlTestRequest(t, request, server.URL)

	require.NotNil(t, recorded, "the request is recorded")
	require.NotEmpty(t, recorded["curl-command"],
		"a replay builds the result from the recorded event, so the command has to be in it")
	require.Equal(t, int64(1), curlCommandBuilds.Load(), "the command is built once, before recording")

	var result *output.ResultEvent
	for _, event := range events {
		if len(event.Results) > 0 {
			result = event.Results[0]
		}
	}
	require.NotNil(t, result)
	require.Equal(t, types.ToString(recorded["curl-command"]), result.CURLCommand)
}

// TestCompileRecordsACurlCommandReader pins that a reader of the part is found
// once, in Compile, next to the raw-response check. The check on each response
// is then a field read, where looking for the reader there would marshal the
// request's operators and fields for every response of the template.
func TestCompileRecordsACurlCommandReader(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "curl-reader"})

	reader := curlTestRequest("curl-reader", "{{BaseURL}}/", http.StatusOK)
	reader.Matchers = []*matchers.Matcher{{
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Part:  "curl-command",
		Words: []string{"X-Curl-Test: one"},
	}}
	require.NoError(t, reader.Compile(executerOpts))
	require.True(t, reader.requireCurlCommand, "Compile records the matcher as a reader of the part")

	plain := curlTestRequest("curl-plain", "{{URL}}/", http.StatusOK)
	require.NoError(t, plain.Compile(executerOpts))
	require.False(t, plain.requireCurlCommand, "a request that reads no part stays lazy")
}
