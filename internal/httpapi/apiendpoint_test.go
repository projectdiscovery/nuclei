package httpapi

import (
	"context"
	"io"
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

// newTestServer returns a server that handles requests as if it listened on
// a loopback address.
func newTestServer(opts *types.Options, limiter *ratelimit.Limiter) *Server {
	srv := New("127.0.0.1:0", opts, limiter)
	srv.loopback = true
	return srv
}

// startServer serves the API on addr and returns its base URL.
func startServer(t *testing.T, addr string, opts *types.Options, limiter *ratelimit.Limiter) string {
	t.Helper()
	srv := New(addr, opts, limiter)
	require.NoError(t, srv.Listen())
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + srv.Addr().String()
}

// newRequest returns a request from a loopback client to a loopback host.
func newRequest(method, body string) *http.Request {
	req := httptest.NewRequest(method, "/api/concurrency", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:9000"
	return req
}

func putSettings(t *testing.T, baseURL, body string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, baseURL+"/api/concurrency", strings.NewReader(body))
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func getSettings(t *testing.T, baseURL string) Concurrency {
	t.Helper()
	resp, err := http.Get(baseURL + "/api/concurrency")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var settings Concurrency
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&settings))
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
		baseURL := startServer(t, "127.0.0.1:0", opts, limiter)

		require.Equal(t, http.StatusOK, putSettings(t, baseURL, `{"rate_limit":2}`))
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
		baseURL := startServer(t, "127.0.0.1:0", opts, limiter)
		// Use up the window, so only the new rate can grant more.
		require.NoError(t, exec.RateLimitTakeContext(context.Background(), ""))
		require.NoError(t, exec.RateLimitTakeContext(context.Background(), ""))

		require.Equal(t, http.StatusOK, putSettings(t, baseURL, `{"rate_limit":5,"rate_limit_duration":"50ms"}`))
		grants := measureGrants(exec)
		require.GreaterOrEqual(t, grants, 5)
		require.LessOrEqual(t, grants, maxGrants(5))

		settings := getSettings(t, baseURL)
		require.Equal(t, 5, settings.RateLimit)
		require.Equal(t, "50ms", settings.RateLimitDuration)
	})

	t.Run("limit on a scan started without one", func(t *testing.T) {
		opts := &types.Options{RateLimit: 0, RateLimitDuration: window}
		limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
		defer limiter.Stop()
		exec := &protocols.ExecutorOptions{Options: opts, RateLimiter: limiter}
		baseURL := startServer(t, "127.0.0.1:0", opts, limiter)

		require.Equal(t, http.StatusOK, putSettings(t, baseURL, `{"rate_limit":3}`))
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

func TestPutRequiresLoopbackClient(t *testing.T) {
	for remote, code := range map[string]int{
		"192.0.2.10:50000":          http.StatusForbidden,
		"[2001:db8::1]:50000":       http.StatusForbidden,
		"127.0.0.1:50000":           http.StatusOK,
		"[::1]:50000":               http.StatusOK,
		"[::ffff:127.0.0.1]:50000":  http.StatusOK,
		"[::ffff:192.0.2.10]:50000": http.StatusForbidden,
	} {
		t.Run(remote, func(t *testing.T) {
			opts := &types.Options{RateLimit: 10, RateLimitDuration: time.Second, TemplateThreads: 25}
			limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
			defer limiter.Stop()
			srv := newTestServer(opts, limiter)

			req := newRequest(http.MethodPut, `{"threads":99,"rate_limit":5}`)
			req.RemoteAddr = remote
			rec := httptest.NewRecorder()
			srv.handleConcurrency(rec, req)
			require.Equal(t, code, rec.Code, rec.Body.String())
			if code != http.StatusOK {
				require.Equal(t, uint(10), limiter.GetLimit())
				require.Equal(t, 25, opts.TemplateThreads)
			}

			get := newRequest(http.MethodGet, "")
			get.RemoteAddr = remote
			rec = httptest.NewRecorder()
			srv.handleConcurrency(rec, get)
			require.Equal(t, http.StatusOK, rec.Code)
		})
	}
}

func TestPutRequiresLoopbackHost(t *testing.T) {
	for host, code := range map[string]int{
		"attacker.example:9000":        http.StatusForbidden,
		"attacker.example":             http.StatusForbidden,
		"127.0.0.1.attacker.example":   http.StatusForbidden,
		"localhost.attacker.example":   http.StatusForbidden,
		"":                             http.StatusForbidden,
		"localhost:9000":               http.StatusOK,
		"LOCALHOST":                    http.StatusOK,
		"127.0.0.1":                    http.StatusOK,
		"[::1]:9000":                   http.StatusOK,
		"[::1]":                        http.StatusOK,
		"[::ffff:127.0.0.1]:9000":      http.StatusOK,
		"[::ffff:192.0.2.10]:9000":     http.StatusForbidden,
		"192.0.2.10:9000":              http.StatusForbidden,
		"localhost:9000@attacker.test": http.StatusForbidden,
		"localhost:port":               http.StatusForbidden,
	} {
		t.Run(host, func(t *testing.T) {
			opts := &types.Options{RateLimit: 10, RateLimitDuration: time.Second, TemplateThreads: 25}
			limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
			defer limiter.Stop()
			srv := newTestServer(opts, limiter)

			req := newRequest(http.MethodPut, `{"threads":99,"rate_limit":5}`)
			req.Host = host
			rec := httptest.NewRecorder()
			srv.handleConcurrency(rec, req)
			require.Equal(t, code, rec.Code, rec.Body.String())
			if code != http.StatusOK {
				require.Equal(t, uint(10), limiter.GetLimit())
				require.Equal(t, 25, opts.TemplateThreads)
			}
		})
	}
}

func TestPutRefusedOnNonLoopbackListener(t *testing.T) {
	opts := &types.Options{RateLimit: 10, RateLimitDuration: time.Second, TemplateThreads: 25}
	limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
	defer limiter.Stop()
	baseURL := startServer(t, ":0", opts, limiter)
	// Reach the wildcard listener from a loopback client with a loopback Host,
	// so only the listener address refuses the change.
	baseURL = strings.Replace(baseURL, "[::]", "127.0.0.1", 1)
	baseURL = strings.Replace(baseURL, "0.0.0.0", "127.0.0.1", 1)

	require.Equal(t, http.StatusForbidden, putSettings(t, baseURL, `{"threads":99,"rate_limit":5}`))
	require.Equal(t, uint(10), limiter.GetLimit())
	settings := getSettings(t, baseURL)
	require.Equal(t, 25, settings.Threads)
	require.Equal(t, 10, settings.RateLimit)
}

// defaultMuxProbe stands for the handlers other packages in the binary register on
// http.DefaultServeMux, such as net/http/pprof through internal/server.
const defaultMuxProbe = "/default-mux-probe/"

var registerDefaultMuxProbe sync.Once

func TestServerDoesNotUseDefaultServeMux(t *testing.T) {
	registerDefaultMuxProbe.Do(func() {
		http.HandleFunc(defaultMuxProbe, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	})
	// The probe is reachable through the default mux, so a 404 below means
	// the API does not serve it.
	rec := httptest.NewRecorder()
	http.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, defaultMuxProbe, nil))
	require.Equal(t, http.StatusOK, rec.Code)

	opts := &types.Options{RateLimit: 10, RateLimitDuration: time.Second}
	limiter := utils.GetRateLimiter(context.Background(), opts.RateLimit, opts.RateLimitDuration)
	defer limiter.Stop()
	baseURL := startServer(t, "127.0.0.1:0", opts, limiter)
	getSettings(t, baseURL)

	resp, err := http.Get(baseURL + defaultMuxProbe)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	_, pattern := http.DefaultServeMux.Handler(httptest.NewRequest(http.MethodGet, "/api/concurrency", nil))
	require.Empty(t, pattern, "the API must not register on http.DefaultServeMux")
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
