package protocolstate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// An attempt that a cancelled request left behind still uses the shared dialer,
// so closing the engine waits for it instead of closing the dialer under it.
func TestCloseWaitsForTrackedDialerAttempt(t *testing.T) {
	executionID := t.Name()
	t.Cleanup(func() { dialerAttempts.Delete(executionID) })
	finish, tracked := TrackDialerAttempt(executionID)
	require.True(t, tracked)

	closed := make(chan struct{})
	go func() {
		Close(executionID)
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("Close returned while a tracked attempt was still using the dialer")
	case <-time.After(200 * time.Millisecond):
	}

	finish()

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the tracked attempt ended")
	}
}

// A cancel can select after Close has taken the tracker. The registration that
// follows must be refused rather than accepted into a wait nobody is holding,
// and an attempt that registered before Close still keeps the dialer open.
func TestDialerAttemptRegisteredAfterCloseIsRefused(t *testing.T) {
	executionID := t.Name()
	t.Cleanup(func() { dialerAttempts.Delete(executionID) })

	finish, tracked := TrackDialerAttempt(executionID)
	require.True(t, tracked)

	closed := make(chan struct{})
	go func() {
		Close(executionID)
		close(closed)
	}()

	// Close has taken the tracker and is waiting on the attempt it counted.
	finish()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the tracked attempt ended")
	}

	lateFinish, lateTracked := TrackDialerAttempt(executionID)
	require.False(t, lateTracked, "a registration after Close would not be waited for, so it must be refused")
	require.Nil(t, lateFinish)

	// The dialer stays open for the attempt that was counted, and a refused one
	// changes nothing: closing again returns at once.
	closedAgain := make(chan struct{})
	go func() {
		Close(executionID)
		close(closedAgain)
	}()
	select {
	case <-closedAgain:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for an attempt that was refused")
	}
}

// A cancel can select after Close even when no attempt was tracked before it.
// Close still has to mark the id as closing, so that late registration is
// refused instead of accepted into a wait that already ended.
func TestDialerAttemptAfterCloseWithNoPriorAttemptIsRefused(t *testing.T) {
	executionID := t.Name()
	t.Cleanup(func() { dialerAttempts.Delete(executionID) })

	Close(executionID)

	lateFinish, lateTracked := TrackDialerAttempt(executionID)
	require.False(t, lateTracked, "a registration after Close would not be waited for, so it must be refused")
	require.Nil(t, lateFinish)
}

// Rebuilding the dialers for a changed policy closes the old ones, so it has to
// wait for the tracked attempts still using them and start a fresh tracker once
// the new dialer is in place.
func TestInitWaitsForTrackedAttemptsOnPolicyChange(t *testing.T) {
	opts := types.DefaultOptions()
	opts.ExecutionId = t.Name()
	require.NoError(t, Init(opts))
	t.Cleanup(func() { Close(opts.ExecutionId) })

	finish, tracked := TrackDialerAttempt(opts.ExecutionId)
	require.True(t, tracked)

	opts.RestrictLocalNetworkAccess = true
	done := make(chan error, 1)
	go func() {
		done <- Init(opts)
	}()

	select {
	case err := <-done:
		finish()
		t.Fatalf("Init closed the old dialers while a tracked attempt was still using them: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	finish()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Init did not return after the tracked attempt ended")
	}

	finishAfter, trackedAfter := TrackDialerAttempt(opts.ExecutionId)
	require.True(t, trackedAfter, "the new dialer must track its attempts")
	finishAfter()
}
