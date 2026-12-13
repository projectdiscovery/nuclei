package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A request that follows a redirect gets its final response from the redirect
// target. A 429 there is that host asking for less traffic, not the origin,
// which answered with a redirect and never complained.
func TestRedirectedBackoffLandsOnTheHostThatAnswered(t *testing.T) {
	g := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond})
	req := &Request{options: &protocols.ExecutorOptions{HostBackoff: g}}
	origin := "http://origin.example/start"
	target := "http://edge.example/limited"

	final, err := http.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Request: final}

	req.observeHostBackoff(origin, resp, nil)

	require.Zero(t, g.Delay(hostratelimit.NormalizeHostPort(origin)),
		"the origin only redirected; it did not ask for less traffic")
	require.Equal(t, 100*time.Millisecond, g.Delay(hostratelimit.NormalizeHostPort(target)),
		"the host that answered 429 has to earn the delay")
}

// The http-to-https correction rewrites the scheme of the same host before the
// send. The wait used the original key, so the outcome has to land there too,
// or the delay the host earned never paces the next request.
func TestSchemeCorrectedBackoffStaysOnTheOriginKey(t *testing.T) {
	g := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond})
	req := &Request{options: &protocols.ExecutorOptions{HostBackoff: g}}
	origin := "http://example.com/x"
	corrected := "https://example.com/x"

	final, err := http.NewRequest(http.MethodGet, corrected, nil)
	require.NoError(t, err)
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Request: final}

	req.observeHostBackoff(origin, resp, nil)

	require.Equal(t, 100*time.Millisecond, g.Delay(hostratelimit.NormalizeHostPort(origin)),
		"a scheme correction is the same host, so the wait key keeps the delay")
}

// An origin that previously earned a delay should recover when it answers with
// a redirect to another host instead of staying permanently delayed.
func TestRedirectedBackoffRecoversOriginOnRedirect(t *testing.T) {
	g := hostbackoff.New(hostbackoff.Config{Step: 100 * time.Millisecond, Factor: 2.0, Decay: 0.8})
	req := &Request{options: &protocols.ExecutorOptions{HostBackoff: g}}
	origin := "http://origin.example/start"
	target := "http://edge.example/limited"
	originKey := hostratelimit.NormalizeHostPort(origin)
	targetKey := hostratelimit.NormalizeHostPort(target)

	// Origin earns a 200ms delay from two 429s.
	g.Observe(originKey, http.StatusTooManyRequests, 0, nil)
	g.Observe(originKey, http.StatusTooManyRequests, 0, nil)
	require.Equal(t, 200*time.Millisecond, g.Delay(originKey))

	// Next request to origin redirects to edge.example which returns 429.
	final, err := http.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Request: final}

	req.observeHostBackoff(origin, resp, nil)

	require.Equal(t, 160*time.Millisecond, g.Delay(originKey),
		"origin answered with a redirect and should decay its prior delay")
	require.Equal(t, 100*time.Millisecond, g.Delay(targetKey),
		"redirect target should still earn the delay for its 429")
}

// Following a redirect to a host that already earned a backoff delay must wait
// on that redirect target's backoff key before issuing the redirected request.
func TestRedirectedBackoffWaitsForTargetBeforeFollowing(t *testing.T) {
	var targetHits atomic.Int32
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL+"/dest", http.StatusFound)
	}))
	defer originServer.Close()

	opts := types.DefaultOptions()
	opts.ExecutionId = t.Name()
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

	g := hostbackoff.New(hostbackoff.Config{Step: 150 * time.Millisecond})
	g.Observe(hostratelimit.NormalizeHostPort(targetServer.URL), http.StatusTooManyRequests, 0, nil)
	execOpts := &protocols.ExecutorOptions{HostBackoff: g}

	client, err := httpclientpool.Get(opts, &httpclientpool.Configuration{
		RedirectFlow: httpclientpool.FollowAllRedirect,
		MaxRedirects: 5,
	}, originServer.URL)
	require.NoError(t, err)

	ctx := httpclientpool.WithRedirectBackoff(context.Background(), execOpts.HostBackoffWait)
	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, originServer.URL+"/start", nil)
	require.NoError(t, err)

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, int32(1), targetHits.Load())
	require.GreaterOrEqual(t, elapsed, 120*time.Millisecond,
		"redirect must wait on the redirect target's backoff delay")

	// Cancellation during redirect target wait aborts before hitting the target.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	cancelCtx = httpclientpool.WithRedirectBackoff(cancelCtx, execOpts.HostBackoffWait)
	req2, err := retryablehttp.NewRequestWithContext(cancelCtx, http.MethodGet, originServer.URL+"/start", nil)
	require.NoError(t, err)

	resp2, err := client.Do(req2)
	if resp2 != nil && resp2.Body != nil {
		_ = resp2.Body.Close()
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, int32(1), targetHits.Load(),
		"cancelled redirect backoff wait must not send the redirected request")
}
