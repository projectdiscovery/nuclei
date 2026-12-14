package protocolstate

import (
	"testing"
	"time"
)

// An attempt that a cancelled request left behind still uses the shared dialer,
// so closing the engine waits for it instead of closing the dialer under it.
func TestCloseWaitsForTrackedDialerAttempt(t *testing.T) {
	executionID := t.Name()
	finish := TrackDialerAttempt(executionID)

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
