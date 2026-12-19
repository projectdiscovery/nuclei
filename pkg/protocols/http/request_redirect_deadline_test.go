package http

import (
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

	time.Sleep(150 * time.Millisecond)
	deadline.extend(2 * time.Second)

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

	deadline.extend(0)

	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the deadline never fired, so an untouched budget no longer bounds the request")
	}
}
