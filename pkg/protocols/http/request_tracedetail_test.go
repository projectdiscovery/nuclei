package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
)

// detailWriter records the trace log lines of every request: with detail, and plain.
type detailWriter struct {
	*testutils.MockOutputWriter
	mu      sync.Mutex
	details []output.RequestDetail
	plain   int
}

func (w *detailWriter) Request(string, string, string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.plain++
}

func (w *detailWriter) RequestWithDetail(_, _, _ string, detail *output.RequestDetail, _ error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.details = append(w.details, *detail)
}

type templateRun struct {
	writer *detailWriter
	events []*output.InternalWrappedEvent
	hits   int32
	target *contextargs.Context
}

// runThreeGets runs a template of three GETs against the handler, whose matcher (any 403) matches a block page too.
func runThreeGets(t *testing.T, handler http.HandlerFunc, detail bool, cache hosterrorscache.CacheInterface) templateRun {
	t.Helper()
	options := testutils.DefaultOptions
	testutils.Init(options)
	previousDetail := options.TraceLogDetail
	options.TraceLogDetail = detail
	t.Cleanup(func() { options.TraceLogDetail = previousDetail })

	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(ts.Close)

	templateID := "three-gets"
	req := &Request{
		ID:     templateID,
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/a", "{{BaseURL}}/b", "{{BaseURL}}/c"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{403},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	writer := &detailWriter{MockOutputWriter: testutils.NewMockOutputWriter(false)}
	executerOpts.Output = writer
	executerOpts.HostErrorsCache = cache
	require.NoError(t, req.Compile(executerOpts))

	var events []*output.InternalWrappedEvent
	ctxArgs := contextargs.NewWithInput(context.Background(), ts.URL)
	err := req.ExecuteWithResults(ctxArgs, make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
		if event.HasOperatorResult() {
			events = append(events, event)
		}
	})
	require.NoError(t, err)
	return templateRun{writer: writer, events: events, hits: hits.Load(), target: ctxArgs}
}

func TestTraceDetail(t *testing.T) {
	writer := runThreeGets(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("12345"))
	}, true, nil).writer

	require.Len(t, writer.details, 3, "one detail per request")
	require.Zero(t, writer.plain, "no plain line besides the detail")
	for _, detail := range writer.details {
		require.Equal(t, "GET", detail.Method)
		require.Equal(t, http.StatusTeapot, detail.StatusCode)
		require.Equal(t, 5, detail.ResponseBytes)
		require.False(t, detail.SentAt.IsZero())
	}
}

func TestTraceWithoutDetailIsUnchanged(t *testing.T) {
	writer := runThreeGets(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}, false, nil).writer

	require.Empty(t, writer.details)
	require.Equal(t, 3, writer.plain)
}
