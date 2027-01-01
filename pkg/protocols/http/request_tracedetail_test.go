package http

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/gologger"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/projectfile"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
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

// runThreeGets runs a template of three GETs against target and returns its
// trace log lines. Requests that get no response end with an error, which the
// trace log records and the test does not need.
func runThreeGets(t *testing.T, target string, detail bool) *detailWriter {
	t.Helper()
	options := testutils.DefaultOptions
	testutils.Init(options)
	previousDetail := options.TraceLogDetail
	options.TraceLogDetail = detail
	t.Cleanup(func() { options.TraceLogDetail = previousDetail })

	return runTraced(t, options, "three-gets", &Request{
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/a", "{{BaseURL}}/b", "{{BaseURL}}/c"},
	}, target)
}

// tracedOptions returns options with -trace-log-detail on an execution of
// their own, so no response is shared with another test.
func tracedOptions(t *testing.T) *types.Options {
	t.Helper()
	return tracedOptionsWith(t, func(*types.Options) {})
}

// tracedOptionsWith is tracedOptions with configure applied before the
// execution starts.
func tracedOptionsWith(t *testing.T, configure func(*types.Options)) *types.Options {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = fmt.Sprintf("trace-detail-%s-%d", t.Name(), time.Now().UnixNano())
	options.Logger = &gologger.Logger{}
	options.TraceLogDetail = true
	configure(options)
	testutils.Init(options)
	t.Cleanup(func() { protocolstate.Close(options.ExecutionId) })
	return options
}

// runTraced runs req as the template templateID against target and returns
// its trace log lines.
func runTraced(t *testing.T, options *types.Options, templateID string, req *Request, target string) *detailWriter {
	t.Helper()
	return runTracedWith(t, options, templateID, req, target, func(*protocols.ExecutorOptions) {})
}

// runTracedWith is runTraced with configure applied to the executer options.
func runTracedWith(t *testing.T, options *types.Options, templateID string, req *Request, target string, configure func(*protocols.ExecutorOptions)) *detailWriter {
	t.Helper()
	req.ID = templateID
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	writer := &detailWriter{MockOutputWriter: testutils.NewMockOutputWriter(false)}
	executerOpts.Output = writer
	configure(executerOpts)
	require.NoError(t, req.Compile(executerOpts))

	ctxArgs := contextargs.NewWithInput(context.Background(), target)
	_ = req.ExecuteWithResults(ctxArgs, make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
	return writer
}

func serve(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestTraceDetail(t *testing.T) {
	writer := runThreeGets(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("12345"))
	}), true)

	require.Len(t, writer.details, 3, "one detail per request")
	require.Zero(t, writer.plain, "no plain line besides the detail")
	for _, detail := range writer.details {
		require.Equal(t, "GET", detail.Method)
		require.Equal(t, http.StatusTeapot, detail.StatusCode)
		require.Equal(t, 5, detail.ResponseBytes)
		require.False(t, detail.SentAt.IsZero())
	}
}

// A request that gets no response is logged with its detail: method and send
// time, no status, no size.
func TestTraceDetailWithoutResponse(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	target := ts.URL
	ts.Close() // nothing listens: every request fails to connect

	writer := runThreeGets(t, target, true)

	require.Len(t, writer.details, 3, "one detail per request")
	require.Zero(t, writer.plain, "no plain line besides the detail")
	for _, detail := range writer.details {
		require.Equal(t, "GET", detail.Method)
		require.Zero(t, detail.StatusCode)
		require.Equal(t, -1, detail.ResponseBytes)
		require.False(t, detail.SentAt.IsZero())
		require.Positive(t, detail.Duration)
	}
}

// A response whose body cannot be read, here gzip with a wrong checksum, is
// logged with its status and no size.
func TestTraceDetailOnUnreadableBody(t *testing.T) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, err := zw.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	body := compressed.Bytes()
	body[len(body)-8] ^= 0xff // the CRC-32 in the trailer no longer matches

	var hits atomic.Int32
	writer := runThreeGets(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write(body)
	}), true)

	require.Positive(t, hits.Load())
	require.Len(t, writer.details, int(hits.Load()), "one detail per request")
	require.Zero(t, writer.plain, "no plain line besides the detail")
	for _, detail := range writer.details {
		require.Equal(t, "GET", detail.Method)
		require.Equal(t, http.StatusTeapot, detail.StatusCode)
		require.Equal(t, -1, detail.ResponseBytes)
		require.False(t, detail.SentAt.IsZero())
		require.Positive(t, detail.Duration)
	}
}

func TestTraceWithoutDetailIsUnchanged(t *testing.T) {
	writer := runThreeGets(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), false)

	require.Empty(t, writer.details)
	require.Equal(t, 3, writer.plain)
}

// A response that is read has the duration of its exchange: a server that
// waits before it answers is not logged as instant.
func TestTraceDetailDurationOfAResponse(t *testing.T) {
	const wait = 50 * time.Millisecond
	writer := runTraced(t, tracedOptions(t), "slow-get", &Request{
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/slow"},
	}, serve(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(wait)
		_, _ = w.Write([]byte("ok"))
	}))

	require.Len(t, writer.details, 1)
	detail := writer.details[0]
	require.Equal(t, http.StatusOK, detail.StatusCode)
	require.Equal(t, 2, detail.ResponseBytes)
	require.GreaterOrEqual(t, detail.Duration, wait)
	require.False(t, detail.SentAt.IsZero())
	require.Empty(t, detail.ServedFrom)
}

// After a followed redirect, the status and size are the final response's,
// and the line names the request that got them.
func TestTraceDetailAfterRedirect(t *testing.T) {
	target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.Redirect(w, r, "/home", http.StatusFound)
		case "/submit":
			http.Redirect(w, r, "/home", http.StatusSeeOther)
		default:
			_, _ = w.Write([]byte("home"))
		}
	})

	for _, tc := range []struct {
		name, path  string
		method      HTTPMethodType
		finalMethod string
	}{
		{name: "same method", path: "/login", method: HTTPGet},
		{name: "method changed", path: "/submit", method: HTTPPost, finalMethod: http.MethodGet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := runTraced(t, tracedOptions(t), "redirected", &Request{
				Method:       HTTPMethodTypeHolder{MethodType: tc.method},
				Path:         []string{"{{BaseURL}}" + tc.path},
				Redirects:    true,
				MaxRedirects: 3,
			}, target)

			require.Len(t, writer.details, 1)
			detail := writer.details[0]
			require.Equal(t, tc.method.String(), detail.Method)
			require.Equal(t, http.StatusOK, detail.StatusCode)
			require.Equal(t, 4, detail.ResponseBytes)
			require.Equal(t, target+"/home", detail.FinalURL)
			require.Equal(t, tc.finalMethod, detail.FinalMethod)
		})
	}

	writer := runTraced(t, tracedOptions(t), "not-redirected", &Request{
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/home"},
	}, target)
	require.Len(t, writer.details, 1)
	require.Empty(t, writer.details[0].FinalURL, "a request that was not redirected names no final URL")
}

// A template answered with the response another template got for the same
// request is logged as served from it, with no send time: the target got one
// request.
func TestTraceDetailOfASharedResponse(t *testing.T) {
	var hits atomic.Int32
	target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	options := tracedOptions(t)
	get := func() *Request {
		return &Request{Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Path: []string{"{{BaseURL}}/same"}}
	}

	first := runTraced(t, options, "first-template", get(), target)
	second := runTraced(t, options, "second-template", get(), target)

	require.EqualValues(t, 1, hits.Load(), "the second template is answered with the first one's response")
	require.Len(t, first.details, 1)
	require.Empty(t, first.details[0].ServedFrom)
	require.False(t, first.details[0].SentAt.IsZero())
	require.Len(t, second.details, 1)
	require.Equal(t, "shared", second.details[0].ServedFrom)
	require.True(t, second.details[0].SentAt.IsZero(), "a request that never reached the target has no send time")
	require.Zero(t, second.details[0].Duration, "the wait for the first template's send is not an exchange")
	require.Equal(t, http.StatusOK, second.details[0].StatusCode)
}

// A second run against a project file is answered from it: the line says so,
// with no send time and no duration, and the target got one request.
func TestTraceDetailOfAProjectFileReplay(t *testing.T) {
	var hits atomic.Int32
	target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	project, err := projectfile.New(&projectfile.Options{Path: t.TempDir(), Cleanup: true})
	require.NoError(t, err)
	t.Cleanup(project.Close)
	withProject := func(executerOpts *protocols.ExecutorOptions) { executerOpts.ProjectFile = project }
	get := func() *Request {
		return &Request{Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Path: []string{"{{BaseURL}}/same"}}
	}

	first := runTracedWith(t, tracedOptions(t), "project-replay", get(), target, withProject)
	second := runTracedWith(t, tracedOptions(t), "project-replay", get(), target, withProject)

	require.EqualValues(t, 1, hits.Load(), "the second run is answered from the project file")
	require.Len(t, first.details, 1)
	require.Empty(t, first.details[0].ServedFrom)
	require.False(t, first.details[0].SentAt.IsZero())
	require.Positive(t, first.details[0].Duration)
	require.Len(t, second.details, 1)
	replay := second.details[0]
	require.Equal(t, "project", replay.ServedFrom)
	require.True(t, replay.SentAt.IsZero(), "a replay has no send time")
	require.Zero(t, replay.Duration, "a replay had no exchange to time")
	require.Equal(t, http.StatusOK, replay.StatusCode)
}

// A repeat GET answered by the HTTP cache says so, with no send time and no
// duration, and the target got one request.
func TestTraceDetailOfAnHTTPCacheHit(t *testing.T) {
	var hits atomic.Int32
	target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write([]byte("ok"))
	})
	options := tracedOptionsWith(t, func(options *types.Options) { options.EnableHTTPCache = true })
	get := func() *Request {
		return &Request{Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Path: []string{"{{BaseURL}}/cached"}}
	}

	first := runTraced(t, options, "cached-get", get(), target)
	second := runTraced(t, options, "cached-get", get(), target)

	require.EqualValues(t, 1, hits.Load(), "the repeat GET is answered by the cache")
	require.Len(t, first.details, 1)
	require.Empty(t, first.details[0].ServedFrom)
	require.False(t, first.details[0].SentAt.IsZero())
	require.Len(t, second.details, 1)
	hit := second.details[0]
	require.Equal(t, "cache", hit.ServedFrom)
	require.True(t, hit.SentAt.IsZero(), "a cache hit has no send time")
	require.Zero(t, hit.Duration, "a cache hit had no exchange to time")
	require.Equal(t, http.StatusOK, hit.StatusCode)
}
