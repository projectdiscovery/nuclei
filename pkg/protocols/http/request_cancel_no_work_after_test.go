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
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestCanceledScanLeavesNoWorkBehind covers what a cancelled scan leaves running. In
// each case the scan is cancelled while work is in flight, and the test asserts that
// once ExecuteWithResults has returned nothing more reaches the server and the
// callback is not called again: a result delivered after the scan considers the
// request done would be attributed to a scan that has already moved on.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestCanceledScanLeavesNoWorkBehind(t *testing.T) {
	t.Run("redirect chain", func(t *testing.T) {
		var hits atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			time.Sleep(150 * time.Millisecond)
			http.Redirect(w, r, srv.URL+"/hop", http.StatusFound)
		}))
		defer srv.Close()

		options := testutils.DefaultOptions.Copy()
		options.Timeout = 10
		options.MaxRedirects = 10
		options.SetExecutionID(t.Name())
		testutils.Init(options)
		defer testutils.Cleanup(options)

		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "probe",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "probe"},
		})
		executerOpts.RateLimiter = nil
		request := &Request{ID: "probe", Redirects: true, Path: []string{"{{BaseURL}}/start"}}
		require.NoError(t, request.Compile(executerOpts))

		ctx, cancel := context.WithCancel(context.Background())
		input := contextargs.NewWithInput(ctx, srv.URL)
		go func() { time.Sleep(400 * time.Millisecond); cancel() }()

		startedAt := time.Now()
		err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
		elapsed := time.Since(startedAt)
		atReturn := hits.Load()
		time.Sleep(600 * time.Millisecond)
		t.Logf("redirect: elapsed=%v err=%v hits_at_return=%d hits_later=%d", elapsed, err, atReturn, hits.Load())
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, elapsed, 2*time.Second, "the redirect chain was not stopped by the cancel")
		require.Equal(t, atReturn, hits.Load(), "a hop reached the server after the cancel returned")
	})

	t.Run("retry", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, _, err := hijacker.Hijack()
			if err != nil {
				return
			}
			_ = conn.Close()
		}))
		defer srv.Close()

		options := testutils.DefaultOptions.Copy()
		options.Timeout = 10
		options.Retries = 5
		options.SetExecutionID(t.Name())
		testutils.Init(options)
		defer testutils.Cleanup(options)

		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "probe-retry",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "probe"},
		})
		executerOpts.RateLimiter = nil
		request := &Request{ID: "probe-retry", Path: []string{"{{BaseURL}}/retry"}}
		require.NoError(t, request.Compile(executerOpts))

		ctx, cancel := context.WithCancel(context.Background())
		input := contextargs.NewWithInput(ctx, srv.URL)
		go func() { time.Sleep(300 * time.Millisecond); cancel() }()

		startedAt := time.Now()
		err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
		elapsed := time.Since(startedAt)
		atReturn := hits.Load()
		time.Sleep(1500 * time.Millisecond)
		t.Logf("retry: elapsed=%v err=%v hits_at_return=%d hits_later=%d", elapsed, err, atReturn, hits.Load())
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, elapsed, time.Second, "the retry backoff was not stopped by the cancel")
		require.Equal(t, atReturn, hits.Load(), "a retry reached the server after the cancel returned")
	})

	t.Run("in flight response", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			time.Sleep(3 * time.Second)
			_, _ = w.Write([]byte("late body"))
		}))
		defer srv.Close()

		options := testutils.DefaultOptions.Copy()
		options.Timeout = 10
		options.SetExecutionID(t.Name())
		testutils.Init(options)
		defer testutils.Cleanup(options)

		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "probe-inflight",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "probe"},
		})
		executerOpts.RateLimiter = nil
		request := &Request{ID: "probe-inflight", Path: []string{"{{BaseURL}}/slow"}}
		require.NoError(t, request.Compile(executerOpts))

		ctx, cancel := context.WithCancel(context.Background())
		input := contextargs.NewWithInput(ctx, srv.URL)
		go func() { time.Sleep(200 * time.Millisecond); cancel() }()

		var callbacks atomic.Int32
		startedAt := time.Now()
		err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) { callbacks.Add(1) })
		elapsed := time.Since(startedAt)
		atReturn := callbacks.Load()
		time.Sleep(3500 * time.Millisecond)
		t.Logf("in flight: elapsed=%v err=%v callbacks_at_return=%d callbacks_later=%d hits=%d", elapsed, err, atReturn, callbacks.Load(), hits.Load())
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, elapsed, 2*time.Second, "the in-flight response was waited out instead of cancelled")
		require.Zero(t, atReturn, "a result was reported for a request the cancel ended")
		require.Equal(t, atReturn, callbacks.Load(), "the callback fired after the cancel returned")
	})
}
