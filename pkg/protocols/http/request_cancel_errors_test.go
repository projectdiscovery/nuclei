package http

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
)

func compileCancelRequest(t *testing.T, request *Request) {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))
}

// A request that ends because the scan is cancelled is not a request error: an
// error matcher must not report it, whatever it asks for.
func TestErrorMatcherIgnoresCancelledScan(t *testing.T) {
	for _, errorKind := range []string{"any", "connection"} {
		t.Run(errorKind, func(t *testing.T) {
			release := make(chan struct{})
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(ts.Close)
			t.Cleanup(func() { close(release) })

			request := &Request{
				ID:   "http-error-cancelled",
				Path: []string{"{{BaseURL}}/"},
				Operators: operators.Operators{Matchers: []*matchers.Matcher{{
					Type:   matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher},
					Errors: []string{errorKind},
				}}},
			}
			compileCancelRequest(t, request)

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			time.AfterFunc(200*time.Millisecond, cancel)

			var events int
			err := request.ExecuteWithResults(contextargs.NewWithInput(ctx, ts.URL), make(output.InternalEvent), make(output.InternalEvent),
				func(e *output.InternalWrappedEvent) {
					if e.OperatorsResult != nil && e.OperatorsResult.Matched {
						events++
					}
				})

			require.Error(t, err)
			require.Zero(t, events, "a cancelled request is not a request error")
		})
	}
}

// A stop-at-first-match cancels the sibling requests still in flight. A
// cancelled sibling is not a request error, so an error matcher reports nothing.
func TestErrorMatcherIgnoresCancelledSiblings(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") == "0" {
			_, _ = io.WriteString(w, "match")
			return
		}
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer ts.Close()

	values := []string{"0", "1", "2", "3", "4", "5"}
	request := &Request{
		ID:               "http-error-cancelled-siblings",
		Path:             []string{"{{BaseURL}}/?v={{v}}"},
		Threads:          6,
		Payloads:         map[string]interface{}{"v": values},
		StopAtFirstMatch: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{
			{Part: "body", Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"match"}},
			{Type: matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher}, Errors: []string{"any"}},
		}},
	}
	compileCancelRequest(t, request)

	var errorEvents int
	_ = request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ts.URL), make(output.InternalEvent), make(output.InternalEvent),
		func(e *output.InternalWrappedEvent) {
			if e != nil && e.RequestError && e.OperatorsResult != nil && e.OperatorsResult.Matched {
				errorEvents++
			}
		})

	require.Zero(t, errorEvents, "a sibling cancelled by stop-at-first-match is not a request error")
}
