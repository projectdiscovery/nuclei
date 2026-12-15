package protocolstate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
