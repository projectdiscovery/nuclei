package http

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A redirect takes its rate-limit slot inside the request, and the send deadline
// covers the chain, so the queueing a hop serves has to come out of the host's
// budget. It is added back only for the wait that happened.
func TestSendDeadlineMovesOutByTheWaitThatHappened(t *testing.T) {
	t.Parallel()

	ctx, deadline := newSendDeadline(t.Context(), 300*time.Millisecond, nil)
	t.Cleanup(deadline.stop)

	deadline.Pause()
	time.Sleep(150 * time.Millisecond)
	deadline.Resume(2 * time.Second)

	time.Sleep(300 * time.Millisecond)
	require.NoError(t, ctx.Err(),
		"a hop that waited 2s for its slot must not spend the exchange's 300ms budget")
}

// A hop that never waits adds nothing, so the deadline fires on the budget the
// request started with.
func TestSendDeadlineWithoutAWaitKeepsItsBudget(t *testing.T) {
	t.Parallel()

	ctx, deadline := newSendDeadline(t.Context(), 100*time.Millisecond, nil)
	t.Cleanup(deadline.stop)

	// the path a hop that never waits takes: the clock stops for a slot wait that
	// lasted no time and restarts with nothing added
	deadline.Pause()
	deadline.Resume(0)

	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the deadline never fired, so an untouched budget no longer bounds the request")
	}
}

// A hop waits for its rate-limit slot under a clock that is stopped for the
// wait. Left running, the clock cancels the hop when the wait is longer than
// what is left of the budget, and the redirect target is never requested.
func TestSendDeadlinePausedThroughARedirectWait(t *testing.T) {
	cause := errors.New("send budget spent")
	ctx, deadline := newSendDeadline(context.Background(), 500*time.Millisecond, cause)
	defer deadline.stop()

	deadline.Pause()
	// longer than the whole budget, so a running clock would have fired
	time.Sleep(800 * time.Millisecond)
	require.NoError(t, ctx.Err(), "a paused deadline must not cancel a hop while it waits for its slot")

	deadline.Resume(800 * time.Millisecond)
	// the deadline is 500ms out from the resume, so a loaded runner has room
	time.Sleep(200 * time.Millisecond)
	require.NoError(t, ctx.Err(), "the clock did not restart with the wait added back")

	select {
	case <-ctx.Done():
		require.ErrorIs(t, context.Cause(ctx), cause)
	case <-time.After(5 * time.Second):
		t.Fatal("a resumed deadline must still end the exchange")
	}
}
