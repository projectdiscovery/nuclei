package httpapi

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"
)

// newTestServer returns a server for a scan whose global limiter is limiter.
func newTestServer(opts *types.Options, limiter *ratelimit.Limiter) *Server {
	srv := New("", opts)
	srv.SetRateLimiter(limiter)
	return srv
}

func newRequest(method, body string) *http.Request {
	return httptest.NewRequest(method, "/api/concurrency", strings.NewReader(body))
}

func putSettings(srv *Server, body string) int {
	rec := httptest.NewRecorder()
	srv.handleConcurrency(rec, newRequest(http.MethodPut, body))
	return rec.Code
}

func getSettings(t *testing.T, srv *Server) Concurrency {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.handleConcurrency(rec, newRequest(http.MethodGet, ""))
	require.Equal(t, http.StatusOK, rec.Code)
	var settings Concurrency
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&settings))
	return settings
}

// countGrants counts the tokens that scan workers take through
// RateLimitTakeContext until ctx ends.
func countGrants(ctx context.Context, exec *protocols.ExecutorOptions) int {
	var grants atomic.Int64
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for exec.RateLimitTakeContext(ctx, "") == nil {
				grants.Add(1)
			}
		}()
	}
	wg.Wait()
	return int(grants.Load())
}

// A fixed window grants at most limit tokens per window, so a measure of
// measureFor sees at most limit*(measureFor/window+1) of them. maxGrants
// allows three more windows for a deadline that fires late under load.
const (
	window     = 50 * time.Millisecond
	measureFor = 300 * time.Millisecond
)

func maxGrants(limit int) int {
	return limit * (int(measureFor/window) + 4)
}

func measureGrants(exec *protocols.ExecutorOptions) int {
	ctx, cancel := context.WithTimeout(context.Background(), measureFor)
	defer cancel()
	return countGrants(ctx, exec)
}

func TestPutRateLimitChangesRunningLimiter(t *testing.T) {
	t.Run("lower limit", func(t *testing.T) {
		opts := &types.Options{RateLimit: 1000, RateLimitDuration: window}
		limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
		defer limiter.Stop()
		exec := &protocols.ExecutorOptions{Options: opts, RateLimiter: limiter}
		srv := newTestServer(opts, limiter)

		require.Equal(t, http.StatusOK, putSettings(srv, `{"rate_limit":2}`))
		// The limit applies from the next window.
		time.Sleep(window + 10*time.Millisecond)
		grants := measureGrants(exec)
		require.Positive(t, grants)
		require.LessOrEqual(t, grants, maxGrants(2))
	})

	t.Run("raise limit and shorten window", func(t *testing.T) {
		opts := &types.Options{RateLimit: 2, RateLimitDuration: 10 * time.Second}
		limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
		defer limiter.Stop()
		exec := &protocols.ExecutorOptions{Options: opts, RateLimiter: limiter}
		srv := newTestServer(opts, limiter)
		// Use up the window, so only the new rate can grant more.
		require.NoError(t, exec.RateLimitTakeContext(context.Background(), ""))
		require.NoError(t, exec.RateLimitTakeContext(context.Background(), ""))

		require.Equal(t, http.StatusOK, putSettings(srv, `{"rate_limit":5,"rate_limit_duration":"50ms"}`))
		grants := measureGrants(exec)
		require.GreaterOrEqual(t, grants, 5)
		require.LessOrEqual(t, grants, maxGrants(5))

		settings := getSettings(t, srv)
		require.Equal(t, 5, settings.RateLimit)
		require.Equal(t, "50ms", settings.RateLimitDuration)
	})

	t.Run("limit on a scan started without one", func(t *testing.T) {
		opts := &types.Options{RateLimit: 0, RateLimitDuration: window}
		limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
		defer limiter.Stop()
		exec := &protocols.ExecutorOptions{Options: opts, RateLimiter: limiter}
		srv := newTestServer(opts, limiter)

		require.Equal(t, http.StatusOK, putSettings(srv, `{"rate_limit":3}`))
		// The limiter stays unlimited until its first window ends.
		time.Sleep(window + 10*time.Millisecond)
		grants := measureGrants(exec)
		require.Positive(t, grants)
		require.LessOrEqual(t, grants, maxGrants(3))
	})
}

func TestPutDoesNotRestartTheWindow(t *testing.T) {
	opts := &types.Options{RateLimit: 2, RateLimitDuration: window}
	limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
	defer limiter.Stop()
	exec := &protocols.ExecutorOptions{Options: opts, RateLimiter: limiter}
	srv := newTestServer(opts, limiter)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		bodies := []string{`{"rate_limit":3,"rate_limit_duration":"50ms"}`, `{"rate_limit":2,"rate_limit_duration":"50ms"}`}
		for i := 0; ctx.Err() == nil; i++ {
			rec := httptest.NewRecorder()
			srv.handleConcurrency(rec, newRequest(http.MethodPut, bodies[i%2]))
			time.Sleep(5 * time.Millisecond)
		}
	}()
	grants := measureGrants(exec)
	cancel()
	<-done
	// Restarting the window on each PUT would keep it from refilling, leaving
	// only the 2 tokens of the first window.
	require.GreaterOrEqual(t, grants, 6)
}

func TestPutRejectsInvalidRate(t *testing.T) {
	tests := []struct {
		name      string
		rateLimit int
		duration  time.Duration
		perHost   bool
		body      string
		code      int
	}{
		{name: "negative limit", rateLimit: 10, duration: time.Second, body: `{"threads":99,"rate_limit":-1}`, code: http.StatusBadRequest},
		{name: "limit out of range", rateLimit: 10, duration: time.Second, body: `{"threads":99,"rate_limit":4294967296}`, code: http.StatusBadRequest},
		{name: "fractional limit", rateLimit: 10, duration: time.Second, body: `{"threads":99,"rate_limit":1.5}`, code: http.StatusBadRequest},
		{name: "negative duration", rateLimit: 10, duration: time.Second, body: `{"threads":99,"rate_limit_duration":"-1s"}`, code: http.StatusBadRequest},
		{name: "zero duration", rateLimit: 10, duration: time.Second, body: `{"threads":99,"rate_limit_duration":"0s"}`, code: http.StatusBadRequest},
		{name: "unparsable duration", rateLimit: 10, duration: time.Second, body: `{"threads":99,"rate_limit_duration":"soon"}`, code: http.StatusBadRequest},
		{name: "limit without a duration", rateLimit: 0, duration: 0, body: `{"threads":99,"rate_limit":5}`, code: http.StatusBadRequest},
		{name: "limit with zero duration", rateLimit: 0, duration: 0, body: `{"threads":99,"rate_limit":5,"rate_limit_duration":"0s"}`, code: http.StatusBadRequest},
		{name: "limit without a duration with per-host", rateLimit: 0, duration: 0, perHost: true, body: `{"threads":99,"rate_limit":5}`, code: http.StatusBadRequest},
		{name: "per-host rate limit", rateLimit: 10, duration: time.Second, perHost: true, body: `{"threads":99,"rate_limit":5}`, code: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := &types.Options{RateLimit: tt.rateLimit, RateLimitDuration: tt.duration, PerHostRateLimit: tt.perHost, TemplateThreads: 25}
			limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
			defer limiter.Stop()
			limit := limiter.GetLimit()
			srv := newTestServer(opts, limiter)

			rec := httptest.NewRecorder()
			srv.handleConcurrency(rec, newRequest(http.MethodPut, tt.body))
			require.Equal(t, tt.code, rec.Code, rec.Body.String())
			require.Equal(t, limit, limiter.GetLimit())
			require.Equal(t, 25, opts.TemplateThreads, "a rejected PUT changes nothing")
		})
	}

	t.Run("per-host rate limit accepts the rate in effect", func(t *testing.T) {
		opts := &types.Options{RateLimit: 10, RateLimitDuration: time.Second, PerHostRateLimit: true, TemplateThreads: 25}
		srv := newTestServer(opts, utils.GetRateLimiter(context.Background(), 0, 0))
		rec := httptest.NewRecorder()
		srv.handleConcurrency(rec, newRequest(http.MethodPut, `{"threads":99,"rate_limit":10,"rate_limit_duration":"1s"}`))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Equal(t, 99, opts.TemplateThreads)
	})
}

func TestPutAcceptsZeroDurationFromGet(t *testing.T) {
	opts := &types.Options{RateLimit: 0, RateLimitDuration: 0, TemplateThreads: 25}
	srv := newTestServer(opts, utils.GetRateLimiter(context.Background(), 0, 0))
	settings := getSettings(t, srv)
	require.Equal(t, 0, settings.RateLimit)
	require.Equal(t, "0s", settings.RateLimitDuration)

	body := fmt.Sprintf(`{"threads":30,"rate_limit":%d,"rate_limit_duration":%q}`, settings.RateLimit, settings.RateLimitDuration)
	rec := httptest.NewRecorder()
	srv.handleConcurrency(rec, newRequest(http.MethodPut, body))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, 30, opts.TemplateThreads)
	settings = getSettings(t, srv)
	require.Equal(t, 0, settings.RateLimit)
	require.Equal(t, "0s", settings.RateLimitDuration)
}

func TestRateLimiterSetAfterStart(t *testing.T) {
	// The runner starts the server before it builds the limiter.
	opts := &types.Options{RateLimitMinute: 600, TemplateThreads: 25}
	srv := New("", opts)

	require.Equal(t, http.StatusBadRequest, putSettings(srv, `{"threads":99,"rate_limit":5}`))
	require.Equal(t, 25, opts.TemplateThreads, "a rejected PUT changes nothing")
	require.Equal(t, http.StatusServiceUnavailable, putSettings(srv, `{"threads":99,"rate_limit":5,"rate_limit_duration":"1s"}`))
	require.Equal(t, 25, opts.TemplateThreads, "a rejected PUT changes nothing")
	require.Equal(t, http.StatusOK, putSettings(srv, `{"threads":99}`))
	require.Equal(t, 99, opts.TemplateThreads)

	// Requests keep coming while the runner sets the rate options up and
	// hands over the limiter built from them.
	ctx, cancel := context.WithCancel(context.Background())
	var served atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				code := putSettings(srv, `{"threads":31,"rate_limit":7,"rate_limit_duration":"1m"}`)
				if code != http.StatusOK && code != http.StatusServiceUnavailable {
					t.Errorf("unexpected status %d", code)
					return
				}
				srv.handleConcurrency(httptest.NewRecorder(), newRequest(http.MethodGet, ""))
				served.Add(1)
			}
		}()
	}
	require.Eventually(t, func() bool { return served.Load() >= 8 }, 5*time.Second, time.Millisecond)
	opts.RateLimit, opts.RateLimitDuration = opts.RateLimitMinute, time.Minute
	limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
	defer limiter.Stop()
	srv.SetRateLimiter(limiter)
	time.Sleep(20 * time.Millisecond)
	cancel()
	wg.Wait()

	require.Equal(t, http.StatusOK, putSettings(srv, `{"rate_limit":7}`))
	require.Equal(t, uint(7), limiter.GetLimit())
	settings := getSettings(t, srv)
	require.Equal(t, 7, settings.RateLimit)
	require.Equal(t, "1m0s", settings.RateLimitDuration)
}

func TestConcurrentSettingsRequestsDoNotRace(t *testing.T) {
	orig := compiler.GetPoolingJsVmConcurrency()
	defer compiler.SetPoolingJsVmConcurrency(orig)

	opts := &types.Options{BulkSize: 25, TemplateThreads: 25, RateLimit: 150, RateLimitDuration: time.Second}
	limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
	defer limiter.Stop()
	exec := &protocols.ExecutorOptions{Options: opts, RateLimiter: limiter}
	srv := newTestServer(opts, limiter)

	// Scan workers take tokens while the requests change the rate.
	ctx, cancel := context.WithCancel(context.Background())
	takers := make(chan int)
	go func() { takers <- countGrants(ctx, exec) }()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				put := httptest.NewRecorder()
				srv.handleConcurrency(put, newRequest(http.MethodPut,
					`{"bulk_size":30,"threads":31,"rate_limit":200,"rate_limit_duration":"2s","payload_concurrency":5,"probe_concurrency":6,"javascript_concurrency":120}`))
				require.Equal(t, http.StatusOK, put.Code)
				get := httptest.NewRecorder()
				srv.handleConcurrency(get, newRequest(http.MethodGet, ""))
				require.Equal(t, http.StatusOK, get.Code)
			}
		}()
	}
	wg.Wait()
	cancel()
	<-takers
}

func TestUpdateSettingsRejectsOversizedBody(t *testing.T) {
	srv := newTestServer(&types.Options{}, utils.GetRateLimiter(context.Background(), 0, 0))
	rec := httptest.NewRecorder()
	body := `{"bulk_size":1,"pad":"` + strings.Repeat("a", 2<<20) + `"}`
	srv.handleConcurrency(rec, newRequest(http.MethodPut, body))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// A client that sends a PUT's headers but never finishes its body must not hold
// the lock that SetRateLimiter needs while the scan starts.
func TestIncompleteRequestBodyDoesNotBlockSetRateLimiter(t *testing.T) {
	opts := &types.Options{RateLimit: 10, RateLimitDuration: time.Second}
	srv := New("", opts)
	ts := httptest.NewServer(http.HandlerFunc(srv.handleConcurrency))
	defer ts.Close()

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = fmt.Fprint(conn, "PUT /api/concurrency HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n{\"threads\":")
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond) // the handler is now waiting for the rest of the body

	limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
	defer limiter.Stop()
	done := make(chan struct{})
	go func() {
		srv.SetRateLimiter(limiter)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SetRateLimiter waited for a request whose body never arrived")
	}
}
