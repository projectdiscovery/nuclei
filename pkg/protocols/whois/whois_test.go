package whois

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	yamlutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
)

func TestWhoisPreservesRegistrarWhoisServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/domain/example.com", r.URL.Path)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.com","port43":"whois.example.com"}`)
	}))
	t.Cleanup(server.Close)

	_, event, _ := runWhoisDurationRequest(t, "example.com", server.URL)
	require.Equal(t, "whois.example.com", event["registrar whois server"])
	var response struct {
		Data            map[string][]string
		KeyDisplayOrder []string
	}
	require.NoError(t, json.Unmarshal([]byte(event["response"].(string)), &response))
	require.Equal(t, []string{"whois.example.com"}, response.Data["Registrar WHOIS Server"])
	require.Contains(t, response.KeyDisplayOrder, "Registrar WHOIS Server")
	require.NotContains(t, response.KeyDisplayOrder, "WHOIS Server")
}

func TestWhoisDuration(t *testing.T) {
	tests := []struct {
		name         string
		query        string
		expectedPath string
		response     string
	}{
		{
			name:         "domain",
			query:        "example.com",
			expectedPath: "/domain/example.com",
			response: `{
				"objectClassName": "domain",
				"ldhName": "example.com",
				"handle": "D123",
				"status": ["active"],
				"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}]
			}`,
		},
		{
			name:         "ip",
			query:        "192.0.2.1",
			expectedPath: "/ip/192.0.2.1",
			response: `{
				"objectClassName": "ip network",
				"handle": "NET-EXAMPLE",
				"startAddress": "192.0.2.0",
				"endAddress": "192.0.2.255"
			}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, tt.expectedPath, r.URL.Path)
				w.Header().Set("Content-Type", "application/rdap+json")
				_, _ = fmt.Fprint(w, tt.response)
			}))
			defer server.Close()

			request, event, values := runWhoisDurationRequest(t, tt.query, server.URL)
			require.Equal(t, templateTypes.WHOISProtocol.String(), event["type"])
			require.Equal(t, tt.query, event["host"])
			require.NotEmpty(t, event["response"])
			requireWhoisDurationField(t, event, "duration")
			require.NotContains(t, event, "duration_1")
			require.Equal(t, event["duration"], values["duration-whois_duration"])
			extractor := &extractors.Extractor{
				Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.DSLExtractor},
				DSL:  []string{"duration"},
			}
			require.NoError(t, extractor.CompileExtractors())
			require.NotEmpty(t, request.Extract(event, extractor))
		})
	}
}

func TestWhoisDurationPartDefinitions(t *testing.T) {
	require.Contains(t, RequestPartDefinitions, "type")
	require.Contains(t, RequestPartDefinitions, "host")
	require.Contains(t, RequestPartDefinitions, "response")
	require.Contains(t, RequestPartDefinitions, "duration")
	require.NotContains(t, RequestPartDefinitions, "duration_ms")
	require.NotContains(t, RequestPartDefinitions, "duration_total")
	require.Equal(t, "whois-id", (&Request{ID: "whois-id"}).GetID())
}

func runWhoisDurationRequest(t *testing.T, query, server string) (*Request, output.InternalEvent, map[string]interface{}) {
	t.Helper()

	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{
		ID:     "duration-whois",
		Query:  query,
		Server: server,
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-whois-duration",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.IsMultiProtocol = true
	require.NoError(t, request.Compile(executerOpts))

	var gotEvent output.InternalEvent
	ctxArgs := contextargs.NewWithInput(context.Background(), query)
	err := request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		gotEvent = event.InternalEvent
	})
	require.NoError(t, err)
	require.NotEmpty(t, gotEvent)
	return request, gotEvent, executerOpts.GetTemplateCtx(ctxArgs.MetaInput).GetAll()
}

func requireWhoisDurationField(t *testing.T, event output.InternalEvent, key string) {
	t.Helper()

	value, ok := event[key].(float64)
	require.Truef(t, ok, "expected %s to be a float64 duration", key)
	// Local mocks can finish within one timer tick (esp. on Windows), so 0s is valid.
	require.GreaterOrEqual(t, value, float64(0))
	require.Less(t, value, float64(60))
}

// An explicit retries value overrides the scan's retries, and an explicit zero
// is kept as zero instead of falling back to the scan's value.
func TestWhoisRetriesOverridesScanDefault(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.Retries = 2
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-retries"})

	tests := []struct {
		name string
		data string
		want int
	}{
		{name: "omitted inherits scan retries", data: "query: example.com\n", want: 2},
		{name: "explicit zero disables retries", data: "query: example.com\nretries: 0\n", want: 0},
		{name: "explicit value overrides scan retries", data: "query: example.com\nretries: 1\n", want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var request Request
			require.NoError(t, yamlutil.UnmarshalStrict([]byte(tt.data), &request))
			require.NoError(t, request.Compile(executerOpts))
			require.Equal(t, tt.want, request.retries)
		})
	}
}

// A query the server failed is sent again, the way every other protocol retries
// a failed request, and the retry is not counted as an error of the scan.
func TestWhoisRetriesAFailedQuery(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.com"}`)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.Retries = 2
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-retry"})
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "whois-retry", Query: "example.com", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "example.com")
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 2, hits.Load(), "the failed query was not sent again")
	require.EqualValues(t, 1, progress.requests.Load())
	require.EqualValues(t, 0, progress.errors.Load(), "a retried query that succeeded is not an error")
}

// The retry count is the number of sends after the first one, and the failure
// of the last one is reported.
func TestWhoisDoesNotRetryBeyondTheLimit(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.Retries = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-no-retry"})
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "whois-no-retry", Query: "example.com", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "example.com")
	require.Error(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 2, hits.Load(), "one send and one resend, no more")
	require.EqualValues(t, 1, progress.errors.Load())
}

// A 404 is the server's answer that the domain is not registered, not a failed
// send, so the query is not sent again: with the default single retry every
// whois template used to double its requests on an unregistered domain.
// A body past the client's limit is refused, and a resend streams the same body
// again for the same answer. With -retries 1 the server saw the request twice
// before this change.
func TestWhoisDoesNotRetryAnOversizedResponse(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write(bytes.Repeat([]byte("a"), 11<<20))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.Retries = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-oversized"})
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "whois-oversized", Query: "oversized.example", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "oversized.example")
	require.Error(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 1, hits.Load(), "an oversized response was sent again")
}

func TestWhoisDoesNotRetryANotFoundQuery(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.Retries = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-not-found"})
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "whois-not-found", Query: "unregistered.example", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "unregistered.example")
	require.Error(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 1, hits.Load(), "a 404 was sent again")
	require.EqualValues(t, 1, progress.errors.Load(), "the not-found answer is reported once")
}
