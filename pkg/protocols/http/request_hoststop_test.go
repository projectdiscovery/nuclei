package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hoststop"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/catchall"
)

type stopRun struct {
	writer *detailWriter
	events []*output.InternalWrappedEvent
	hits   int32
	target *contextargs.Context
}

// runBlockedGets runs a template of three GETs against the handler, whose
// matcher (any 403) matches a block page too, with the stop cache in place.
// setup, when given, runs before the requests are sent.
func runBlockedGets(t *testing.T, handler http.HandlerFunc, detail bool, cache hosterrorscache.CacheInterface, setup ...func(*protocols.ExecutorOptions, *contextargs.Context)) stopRun {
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
	for _, prepare := range setup {
		prepare(executerOpts, ctxArgs)
	}
	err := req.ExecuteWithResults(ctxArgs, make(output.InternalEvent), make(output.InternalEvent), func(event *output.InternalWrappedEvent) {
		if event.HasOperatorResult() {
			events = append(events, event)
		}
	})
	// a stopped host skips the requests after the block, as an unresponsive one does
	require.True(t, err == nil || errors.Is(err, hosterrorscache.ErrUnresponsiveHost), "unexpected error: %v", err)
	return stopRun{writer: writer, events: events, hits: hits.Load(), target: ctxArgs}
}

const challengeRules = `
- name: cloudflare-challenge
  matchers-condition: and
  matchers:
    - type: status
      status: [403]
    - type: word
      part: header
      words: ["cf-mitigated: challenge"]
      case-insensitive: true
`

func challengeStopCache(t *testing.T) *hoststop.Cache {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(path, []byte(challengeRules), 0o600))
	rules, err := hoststop.Load(path)
	require.NoError(t, err)
	return hoststop.New(nil, rules)
}

func TestHostStopOnBlock(t *testing.T) {
	cache := challengeStopCache(t)
	run := runBlockedGets(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Just a moment..."))
	}, true, cache)

	require.Equal(t, int32(1), run.hits, "nothing is sent after the block")
	require.Empty(t, run.events, "nothing is matched on the block page")
	rule, ok := cache.Stopped(run.target)
	require.True(t, ok)
	require.Equal(t, "cloudflare-challenge", rule)
	require.Len(t, run.writer.details, 1)
	require.Equal(t, "cloudflare-challenge", run.writer.details[0].Stopped)
	require.Equal(t, http.StatusForbidden, run.writer.details[0].StatusCode)
}

func TestHostStopIgnoresOrdinaryAnswers(t *testing.T) {
	cache := challengeStopCache(t)
	run := runBlockedGets(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // a 403 without the challenge header is the app's own answer
		_, _ = w.Write([]byte("forbidden"))
	}, true, cache)

	require.Equal(t, int32(3), run.hits)
	require.Len(t, run.events, 3)
	_, ok := cache.Stopped(run.target)
	require.False(t, ok)
	for _, detail := range run.writer.details {
		require.Empty(t, detail.Stopped)
	}
}

// A rule on the full response stops the host although the template's own
// matcher (a status) never needs the full response.
func TestHostStopOnFullResponseRule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
- name: block-page
  matchers:
    - type: word
      part: response
      words: ["Access denied"]
`), 0o600))
	rules, err := hoststop.Load(path)
	require.NoError(t, err)
	cache := hoststop.New(nil, rules)

	run := runBlockedGets(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Access denied"))
	}, false, cache)

	require.Equal(t, int32(1), run.hits, "nothing is sent after the block")
	require.Empty(t, run.events)
	rule, ok := cache.Stopped(run.target)
	require.True(t, ok)
	require.Equal(t, "block-page", rule)
}

// A rule on the raw body stops the host although no template matcher reads raw parts.
func TestHostStopOnRawBodyRule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
- name: raw-block-page
  matchers:
    - type: word
      part: raw_body
      words: ["Access denied"]
`), 0o600))
	rules, err := hoststop.Load(path)
	require.NoError(t, err)
	cache := hoststop.New(nil, rules)

	run := runBlockedGets(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Access denied"))
	}, false, cache)

	require.Equal(t, int32(1), run.hits, "nothing is sent after the block")
	require.Empty(t, run.events)
	rule, ok := cache.Stopped(run.target)
	require.True(t, ok)
	require.Equal(t, "raw-block-page", rule)
}

// A rule reads the response as received, not a template context value of the
// same name (a flow's set("body", ...)) merged over it.
func TestHostStopReadsTheResponseNotTheTemplateContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
- name: block-page
  matchers:
    - type: word
      part: body
      words: ["Access denied"]
`), 0o600))
	rules, err := hoststop.Load(path)
	require.NoError(t, err)
	cache := hoststop.New(nil, rules)

	run := runBlockedGets(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Access denied"))
	}, false, cache, func(opts *protocols.ExecutorOptions, target *contextargs.Context) {
		opts.GetTemplateCtx(target.MetaInput).Set("body", "saved by the flow")
	})

	require.Equal(t, int32(1), run.hits, "nothing is sent after the block")
	_, ok := cache.Stopped(run.target)
	require.True(t, ok)
}

func stopCacheWith(t *testing.T, rules string) *hoststop.Cache {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(path, []byte(rules), 0o600))
	loaded, err := hoststop.Load(path)
	require.NoError(t, err)
	return hoststop.New(nil, loaded)
}

// A shared response arrives at once, so a rule on the duration would judge
// the copy's timing, not the host's.
func TestHostStopDurationRuleTurnsOffResponseSharing(t *testing.T) {
	compile := func(cache hosterrorscache.CacheInterface) *Request {
		options := testutils.DefaultOptions
		testutils.Init(options)
		req := &Request{
			ID:     "one-get",
			Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
			Path:   []string{"{{BaseURL}}/a"},
			Operators: operators.Operators{Matchers: []*matchers.Matcher{{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{200},
			}}},
		}
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "one-get",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
		})
		executerOpts.HostErrorsCache = cache
		require.NoError(t, req.Compile(executerOpts))
		return req
	}

	require.True(t, compile(challengeStopCache(t)).sharesResponse, "a rule that does not read the duration keeps sharing")
	require.False(t, compile(stopCacheWith(t, `
- name: slow-block
  matchers-condition: and
  matchers:
    - type: status
      status: [403]
    - type: dsl
      dsl: ["duration < 0.1"]
`)).sharesResponse)
}

// stopOnFirstRequest returns a server whose first request stops its host in
// cache, as a block page another request got would, and the count of requests
// it received.
func stopOnFirstRequest(t *testing.T, cache *hoststop.Cache, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			cache.Stop(contextargs.NewWithInput(context.Background(), ts.URL), "other-request")
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return ts, &hits
}

// An analyzer sends no probe to a host another request stopped while this
// request's response was on its way.
func TestHostStopEndsAnalyzerProbes(t *testing.T) {
	run := func(cache *hoststop.Cache, stop bool) int32 {
		options := testutils.DefaultOptions
		testutils.Init(options)
		var hits atomic.Int32
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// the fuzzed request is the one whose response the analyzer follows
			if hits.Add(1) == 1 && stop {
				require.Contains(t, r.URL.RawQuery, "1337")
				cache.Stop(contextargs.NewWithInput(context.Background(), ts.URL), "other-request")
			}
			_, _ = w.Write([]byte("ok"))
		}))
		t.Cleanup(ts.Close)

		req := &Request{
			ID:     "dast-crlf",
			Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
			Path:   []string{"{{BaseURL}}"},
			Fuzzing: []*fuzz.Rule{{
				Type: "replace", Part: "query", Mode: "single", Keys: []string{"q"},
				Fuzz: fuzz.SliceOrMapSlice{Value: []string{"1337"}},
			}},
			Analyzer: &analyzers.AnalyzerTemplate{Name: "crlf"},
			Operators: operators.Operators{Matchers: []*matchers.Matcher{{
				Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
				DSL:  []string{"analyzer == true"},
			}}},
		}
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "dast-crlf",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.High}, Name: "dast-crlf"},
		})
		executerOpts.HostErrorsCache = cache
		require.NoError(t, req.Compile(executerOpts))
		err := req.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ts.URL+"/?q=seed"), output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})
		require.True(t, err == nil || errors.Is(err, hosterrorscache.ErrUnresponsiveHost), "unexpected error: %v", err)
		return hits.Load()
	}

	require.Greater(t, run(challengeStopCache(t), false), int32(1), "the analyzer probes a host that is not stopped")
	require.Equal(t, int32(1), run(challengeStopCache(t), true), "no probe follows the stop")
}

// Catch-all calibration sends no probe to a host another request stopped, and
// with nothing to compare, the match stands.
func TestHostStopEndsCatchAllProbes(t *testing.T) {
	cache := challengeStopCache(t)
	ts, hits := stopOnFirstRequest(t, cache, appShell)

	require.True(t, matchesEnv(t, ts.URL, catchall.New(0), "exposure", "<html", func(opts *protocols.ExecutorOptions) {
		opts.HostErrorsCache = cache
	}))
	require.EqualValues(t, 1, hits.Load(), "no calibration probe follows the stop")
}
