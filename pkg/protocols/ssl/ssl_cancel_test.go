package ssl //nolint:testpackage // it builds the unexported Request

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/ratelimit"
)

// silentListener accepts connections and answers nothing, so the TLS handshake
// can only end at the deadline tlsx sets on the connection. The returned channel
// is closed once the first connection is in, which is when the client is in the
// handshake.
func silentListener(t *testing.T) (net.Listener, <-chan struct{}, *atomic.Int32) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var accepted atomic.Int32
	ready := make(chan struct{})
	var readyOnce sync.Once
	var mu sync.Mutex
	var conns []net.Conn

	// acceptDone lets cleanup wait until the loop can no longer append a
	// connection, so no accepted connection is left open behind it.
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			readyOnce.Do(func() { close(ready) })
		}
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		<-acceptDone
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	return listener, ready, &accepted
}

// TestSSLScanStopsOnCancel covers a cancelled scan against a host that accepts the
// connection and never finishes the handshake. tlsx exposes no context, so the
// scan used to sit in the handshake until the configured timeout ran out, and
// with cipher enumeration until it ran out once per cipher. Cancelling has to
// return the scan at once instead.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestSSLScanStopsOnCancel(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	// The handshake is only bounded by this timeout: a scan that waits it out
	// cannot pass the bound below.
	options.Timeout = 10
	options.Retries = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	// Registered after the options cleanup, so the connections are closed first and
	// the attempt the cancelled scan leaves behind ends before the dialer does.
	listener, ready, accepted := silentListener(t)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-cancel"})
	request := &Request{ID: "ssl-cancel", Address: dialedAddress}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	input := contextargs.NewWithInput(ctx, listener.Addr().String())

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	// Cancel only once the connection is in: a cancel before that ends the scan
	// in the pre-connect guard, which says nothing about the handshake.
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the scan never reached the handshake, so it proves nothing about cancelling it")
	}

	cancel()
	cancelledAt := time.Now()

	select {
	case err := <-done:
		require.Positive(t, accepted.Load(), "the scan never reached the handshake, so it proves nothing about cancelling it")
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, time.Since(cancelledAt), 2*time.Second, "the cancelled scan waited out the handshake timeout")
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled scan did not return")
	}
}

// TestSSLDialerCloseDoesNotWaitForAnAnsweredConnect covers the other half of the
// cancel path: closing the engine while a scan runs on a context that never
// cancels, as the CLI's signal handler does. The connect of such a scan ends with
// its request, so closing the dialer must not sit out its handshake.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestSSLDialerCloseDoesNotWaitForAnAnsweredConnect(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	// The handshake is only bounded by this timeout: a close that waits it out
	// cannot pass the bound below.
	options.Timeout = 10
	options.Retries = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	listener, ready, accepted := silentListener(t)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-close"})
	request := &Request{ID: "ssl-close", Address: dialedAddress}
	require.NoError(t, request.Compile(executerOpts))

	// No cancel: the scan keeps running while the engine closes, as a scan does
	// when the CLI receives its signal.
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), listener.Addr().String()), nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the scan never reached the handshake, so it proves nothing about closing")
	}

	closedAt := time.Now()
	protocolstate.Close(options.ExecutionId)
	require.Less(t, time.Since(closedAt), 2*time.Second, "closing the engine waited out the handshake of a scan that was not cancelled")
	require.Positive(t, accepted.Load(), "the scan never reached the handshake, so it proves nothing about closing")
}

// TestSSLCancelDuringRateLimitIsNotAFailedRequest covers a cancel while the scan
// waits for a rate-limit token before the connect. It ends as a cancellation,
// not as a failed request against the host.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestSSLCancelDuringRateLimitIsNotAFailedRequest(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.Timeout = 10
	options.Retries = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-rate-cancel"})
	executerOpts.IsMultiProtocol = true
	progress := &countingProgress{}
	executerOpts.Progress = progress
	executerOpts.RateLimiter.Stop()
	executerOpts.RateLimiter = ratelimit.New(context.Background(), 1, time.Hour)
	t.Cleanup(executerOpts.RateLimiter.Stop)

	var requestErrors atomic.Int32
	executerOpts.Output.(*testutils.MockOutputWriter).RequestCallback = func(string, string, string, error) {
		requestErrors.Add(1)
	}

	request := &Request{ID: "ssl-rate-cancel", Address: dialedAddress}
	require.NoError(t, request.Compile(executerOpts))

	const address = "192.0.2.1:443"
	require.NoError(t, executerOpts.RateLimitTakeContext(context.Background(), address))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	input := contextargs.NewWithInput(ctx, address)

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	// The token is spent, so the scan is waiting in RateLimitTakeContext by now.
	select {
	case err := <-done:
		t.Fatalf("the scan returned without waiting for a rate-limit token: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.NotContains(t, err.Error(), "could not take rate limit")
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled scan did not return from the rate-limit wait")
	}

	require.Zero(t, requestErrors.Load(), "a cancelled scan must not report a failed request")
	require.Zero(t, progress.requests.Load())
	require.Zero(t, progress.errors.Load())
}

// TestSSLConnectWithFallbackSkipsFallbackOnCancel covers proxied auto mode when
// the scan context is cancelled before the primary backend returns an error.
// connectWithFallback must return the cancellation error instead of starting
// the fallback backend.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestSSLConnectWithFallbackSkipsFallbackOnCancel(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.Retries = 1
	options.AliveHttpProxy = "http://127.0.0.1:1"
	options.ExcludeTargets = []string{"192.0.2.1"}
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-fallback-cancel"})
	request := &Request{ID: "ssl-fallback-cancel", Address: dialedAddress}
	require.NoError(t, request.Compile(executerOpts))
	require.NotNil(t, request.tlsxFallback, "proxied auto mode must configure a fallback backend")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	response, err := request.connectWithFallback(ctx, "192.0.2.1", "192.0.2.1", "443")
	require.Nil(t, response)
	require.ErrorIs(t, err, context.Canceled)
	require.NotContains(t, err.Error(), "fallback:")
}
