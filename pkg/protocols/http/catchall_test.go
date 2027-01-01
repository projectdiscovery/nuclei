package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/catchall"
)

const appShell = `<!doctype html><html><head><title>Acme</title></head><body><div id="root"></div></body></html>`

// singlePageApp serves its shell for every path except the files it really
// has, and counts the requests it receives.
func singlePageApp(t *testing.T, files map[string]string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if body, ok := files[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		_, _ = w.Write([]byte(appShell))
	}))
	t.Cleanup(ts.Close)
	return ts, &requests
}

// matchesEnv runs a loose .env template, the kind that fires on any HTML page,
// and reports whether it produced a result.
// setup, when given, adjusts the executor options before the template is compiled.
func matchesEnv(t *testing.T, target string, detector *catchall.Detector, tags string, word string, setup ...func(*protocols.ExecutorOptions)) bool {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "loose-env",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.High}, Name: "loose-env", Tags: stringslice.StringSlice{Value: []string{tags}}},
	})
	executerOpts.CatchAll = detector
	for _, prepare := range setup {
		prepare(executerOpts)
	}
	request := &Request{
		Path:   []string{"{{BaseURL}}/.env"},
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Operators: operators.Operators{Matchers: []*matchers.Matcher{
			{Type: matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher}, Status: []int{http.StatusOK}},
			{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{word}},
		}, MatchersCondition: "and"},
	}
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), target), output.InternalEvent{}, output.InternalEvent{}, func(event *output.InternalWrappedEvent) {
		matched = matched || event.HasResults()
	})
	require.NoError(t, err)
	return matched
}

func TestCatchAllPageMatchIsDropped(t *testing.T) {
	ts, _ := singlePageApp(t, nil)

	require.True(t, matchesEnv(t, ts.URL, nil, "exposure", "<html"), "without calibration the app shell passes for .env")
	require.False(t, matchesEnv(t, ts.URL, catchall.New(0), "exposure", "<html"))
}

func TestRealFileOnCatchAllHostIsKept(t *testing.T) {
	ts, _ := singlePageApp(t, map[string]string{"/.env": "DB_HOST=db\nDB_PASSWORD=hunter2\n"})

	require.True(t, matchesEnv(t, ts.URL, catchall.New(0), "exposure", "DB_PASSWORD"))
}

func TestHostWideTemplateKeepsCatchAllMatch(t *testing.T) {
	ts, _ := singlePageApp(t, nil)

	require.True(t, matchesEnv(t, ts.URL, catchall.New(0), "tech", `<title>Acme</title>`), "the app is still Acme on its catch-all page")
}

func TestNoMatchSendsNoProbes(t *testing.T) {
	ts, requests := singlePageApp(t, nil)

	require.False(t, matchesEnv(t, ts.URL, catchall.New(0), "exposure", "DB_PASSWORD"))
	require.EqualValues(t, 1, requests.Load(), "calibration only probes a host once a template matched")
}

// A redirect-following request drops the client's own clock so the request's
// send deadline covers the chain. A catchall probe reuses that client but is not
// that request, so its timeout has to bound the probe as well: a host that
// sends headers and stalls the body would otherwise hold the worker until the
// body ends.
func TestCatchAllProbeIsBoundedByTheRequestTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			_, _ = w.Write([]byte(appShell))
			return
		}
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-time.After(5 * time.Second):
			_, _ = w.Write([]byte(appShell))
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.Timeout = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "catchall-probe-timeout",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.High}, Name: "catchall-probe-timeout"},
	})
	executerOpts.CatchAll = catchall.New(0)
	request := &Request{
		Path:      []string{"{{BaseURL}}/.env"},
		Redirects: true,
		Method:    HTTPMethodTypeHolder{MethodType: HTTPGet},
		Operators: operators.Operators{Matchers: []*matchers.Matcher{
			{Type: matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher}, Status: []int{http.StatusOK}},
			{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"<html"}},
		}, MatchersCondition: "and"},
	}
	require.NoError(t, request.Compile(executerOpts))
	t.Cleanup(executerOpts.RateLimiter.Stop)

	started := time.Now()
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), server.URL), output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})
	require.NoError(t, err)
	require.Less(t, time.Since(started), 3*time.Second,
		"the catchall probe held the worker past the request timeout, so the probe had no clock")
}

// matchesStatus runs a template that matches on status alone and reports whether
// it produced a result.
func matchesStatus(t *testing.T, target string, detector *catchall.Detector, status int) bool {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "redirect-status",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.High}, Name: "redirect-status"},
	})
	executerOpts.CatchAll = detector
	request := &Request{
		Path:   []string{"{{BaseURL}}/admin"},
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Operators: operators.Operators{Matchers: []*matchers.Matcher{
			{Type: matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher}, Status: []int{status}},
		}},
	}
	require.NoError(t, request.Compile(executerOpts))

	var matched bool
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), target), output.InternalEvent{}, output.InternalEvent{}, func(event *output.InternalWrappedEvent) {
		matched = matched || event.HasResults()
	})
	require.NoError(t, err)
	return matched
}

// A host that answers every path with the same unparsable Location is a
// catch-all host like any other: the probes keep the 3xx they are sent, so the
// baseline is recorded and the template's own 302 is not reported as a finding.
func TestUnparsableRedirectCatchAllIsDropped(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", `\\127.0.0.1:1/x`)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(server.Close)

	require.True(t, matchesStatus(t, server.URL, nil, http.StatusFound), "without calibration the redirect passes for /admin")
	require.False(t, matchesStatus(t, server.URL, catchall.New(0), http.StatusFound), "the host answers every path the same way, so the match is a catch-all page")
}
