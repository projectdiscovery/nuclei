package http

import (
	"context"
	nethttp "net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
)

// Waiting for an endpoint slot uses the request's own context, so a worker
// that is cancelled while queued stops waiting and leaves the queue.
func TestAdmitWaitUsesRequestContext(t *testing.T) {
	limit := hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})
	r := &Request{options: &protocols.ExecutorOptions{Options: &types.Options{}, HostLimit: limit}}
	held, err := limit.Acquire(context.Background(), "example.com:80")
	require.NoError(t, err)
	t.Cleanup(func() { held.Release(hostlimit.Outcome{}) })

	reqCtx, cancel := context.WithCancel(context.Background())
	rr, err := retryablehttp.NewRequestWithContext(reqCtx, nethttp.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	gen := &generatedRequest{request: rr, original: &Request{}}

	done := make(chan error, 1)
	go func() {
		_, admitErr := r.admitToEndpoint(gen)
		done <- admitErr
	}()

	select {
	case err := <-done:
		t.Fatalf("admission returned while the endpoint was full: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("a cancelled waiter stayed queued")
	}
}

// Queue time is not charged to the request deadline. The request keeps its own
// context, including the worker cancellation it carries.
func TestAdmitDoesNotExtendRequestDeadline(t *testing.T) {
	limit := hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})
	r := &Request{options: &protocols.ExecutorOptions{Options: &types.Options{}, HostLimit: limit}}
	held, err := limit.Acquire(context.Background(), "example.com:80")
	require.NoError(t, err)
	go func() {
		time.Sleep(50 * time.Millisecond)
		held.Release(hostlimit.Outcome{})
	}()

	reqCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rr, err := retryablehttp.NewRequestWithContext(reqCtx, nethttp.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	gen := &generatedRequest{request: rr, original: &Request{}}
	before, ok := gen.request.Context().Deadline()
	require.True(t, ok)

	ticket, err := r.admitToEndpoint(gen)
	require.NoError(t, err)
	require.NotNil(t, ticket)
	t.Cleanup(func() { ticket.Release(hostlimit.Outcome{}) })

	after, ok := gen.request.Context().Deadline()
	require.True(t, ok)
	require.Equal(t, before, after, "queue time must not change the request deadline")
	require.Equal(t, reqCtx, gen.request.Context(), "admission must keep the request's own context")
	cancel()
	require.ErrorIs(t, gen.request.Context().Err(), context.Canceled)
}

// An unsafe or pipelined request queues on the worker's wait context, so a
// stop-at-first-match that cancels the worker also drops the queued request.
func TestAdmitURLWaitFollowsWorkerContext(t *testing.T) {
	limit := hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})
	r := &Request{options: &protocols.ExecutorOptions{Options: &types.Options{}, HostLimit: limit}}
	held, err := limit.Acquire(context.Background(), "example.com:80")
	require.NoError(t, err)
	t.Cleanup(func() { held.Release(hostlimit.Outcome{}) })

	workerCtx, cancel := context.WithCancel(context.Background())
	gen := &generatedRequest{original: &Request{Unsafe: true}, waitCtx: workerCtx}

	done := make(chan error, 1)
	go func() {
		_, admitErr := r.admitURLToEndpoint(context.Background(), gen, "http://example.com")
		done <- admitErr
	}()

	select {
	case err := <-done:
		t.Fatalf("admission returned while the endpoint was full: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("a cancelled worker stayed queued")
	}
}

// Without adaptive concurrency admission is a no-op.
func TestAdmitWithoutLimiter(t *testing.T) {
	r := &Request{options: &protocols.ExecutorOptions{Options: &types.Options{}}}
	rr, _ := retryablehttp.NewRequest(nethttp.MethodGet, "http://example.com/", nil)
	ticket, err := r.admitToEndpoint(&generatedRequest{request: rr})
	require.NoError(t, err)
	require.Nil(t, ticket)
}

// Under the queue scheduler the per-host limit is the only adaptive limit an
// http request waits on.
func TestAdmitSkipsEndpointLimitUnderQueue(t *testing.T) {
	limit := hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})
	r := &Request{options: &protocols.ExecutorOptions{
		Options:        &types.Options{},
		HostLimit:      limit,
		QueueHostLimit: hostlimit.NewController(hostlimit.Config{MaxLimit: 2}),
	}}
	held, err := limit.Acquire(context.Background(), "example.com:80")
	require.NoError(t, err)
	t.Cleanup(func() { held.Release(hostlimit.Outcome{}) })

	rr, err := retryablehttp.NewRequestWithContext(context.Background(), nethttp.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)
	ticket, err := r.admitToEndpoint(&generatedRequest{request: rr, original: &Request{}})
	require.NoError(t, err)
	require.Nil(t, ticket)
	ticket, err = r.admitURLToEndpoint(context.Background(), &generatedRequest{original: &Request{}}, "http://example.com/")
	require.NoError(t, err)
	require.Nil(t, ticket)
	require.True(t, r.holdsQueueSlot(&generatedRequest{request: rr, original: &Request{}}))

	// pipelined and race requests take no queue slot, so the endpoint limiter
	// still bounds them
	for _, original := range []*Request{{Pipeline: true}, {Race: true}} {
		require.False(t, r.holdsQueueSlot(&generatedRequest{request: rr, original: original}))
	}
	pipelined := &generatedRequest{request: rr, original: &Request{Pipeline: true}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	pipelined.waitCtx = ctx
	_, err = r.admitToEndpoint(pipelined)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
