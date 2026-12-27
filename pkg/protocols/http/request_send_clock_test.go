package http

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
)

// A chain that runs out of time is a deadline, not a cancellation: the client's
// own clock reported context.DeadlineExceeded and callers read that. The clock
// that replaced it cancels its context, so the error is given the deadline back
// while it still names the cause the clock fired with.
func TestSendClockExpiryKeepsTheDeadlineClassification(t *testing.T) {
	t.Parallel()

	ctx, deadline := newSendDeadline(t.Context(), 50*time.Millisecond, ErrHttpEngineRequestDeadline)
	t.Cleanup(deadline.stop)

	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the send clock never fired")
	}

	err := sendClockError(ctx, context.Canceled)
	require.ErrorIs(t, err, context.DeadlineExceeded,
		"an expired send clock must still read as a deadline")
	require.ErrorIs(t, err, ErrHttpEngineRequestDeadline,
		"the error must still name the cause the clock fired with")
	require.NotErrorIs(t, err, context.Canceled,
		"a deadline is not a cancellation, and the host backoff drops cancellations")
}

// A scan that stops is a cancellation, not the host: the send clock carries the
// scan's own cancellation, and the error stays context.Canceled so the host is
// not slowed for a request nobody waited for.
func TestSendClockKeepsAParentCancellationCanceled(t *testing.T) {
	t.Parallel()

	parent, cancel := context.WithCancel(t.Context())
	ctx, deadline := newSendDeadline(parent, time.Minute, ErrHttpEngineRequestDeadline)
	t.Cleanup(deadline.stop)

	cancel()

	err := sendClockError(ctx, context.Canceled)
	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, context.DeadlineExceeded,
		"a stopped scan must not be recorded as a host that never answered")
}

// With -timeout 0 the chain has no budget of its own, and the client keeps no
// clock, so the bound the client clock gave has to come back: HttpTimeout, which
// stays set. Without it a fuzz request on a stalled body has no bound at all.
func TestChainBudgetFallsBackToTheClientClock(t *testing.T) {
	t.Parallel()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 0
	//nolint:exhaustruct,exhaustruct_v5 // only the fields under test are set
	request := &Request{options: &protocols.ExecutorOptions{Options: options}}

	require.Equal(t, options.GetTimeouts().HttpTimeout, request.chainBudget(0, nil),
		"-timeout 0 must keep the client clock's bound on the chain")
}
