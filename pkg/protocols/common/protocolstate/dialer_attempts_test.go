package protocolstate

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// An attempt that a cancelled request left behind still uses the shared dialer,
// so closing the engine waits for it instead of closing the dialer under it.
func TestCloseWaitsForTrackedDialerAttempt(t *testing.T) {
	executionID := t.Name()
	initExecution(t, executionID)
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
	initExecution(t, executionID)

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
	t.Cleanup(func() {
		Close(opts.ExecutionId)
		// The two dialers this test builds each open a leveldb history, and its
		// mempool drain goroutine outlives the close by a tick. The package's
		// leak check runs after this test, so the teardown waits the pools out
		// instead of leaving them for it to find.
		waitForLevelDBDrain(t)
	})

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

// Closing an engine keeps its own tracker, so a registration that arrives after
// Close is still refused, but it must not keep one for every engine an SDK
// creates: the tracker of an execution that is closed and idle is dropped when
// the next execution closes.
func TestClosedTrackersDoNotAccumulate(t *testing.T) {
	prefix := t.Name() + "-"
	for i := 0; i < 100; i++ {
		Close(fmt.Sprintf("%s%d", prefix, i))
	}

	kept := 0
	dialerAttempts.Range(func(key, _ any) bool {
		if id, ok := key.(string); ok && strings.HasPrefix(id, prefix) {
			kept++
		}
		return true
	})
	require.Equal(t, 1, kept, "only the execution that closed last keeps its tracker")

	// The one that is kept still refuses a registration, so the guarantee that
	// made the tracker outlive Close is unchanged.
	finish, tracked := TrackDialerAttempt(fmt.Sprintf("%s%d", prefix, 99))
	require.False(t, tracked)
	require.Nil(t, finish)
}

// waitForLevelDBDrain waits for the leveldb mempool drain goroutines to exit,
// which they do shortly after the database they belong to is closed.
func waitForLevelDBDrain(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !hasGoroutine("mpoolDrain") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Log("a leveldb mempool drain goroutine was still running after 5s")
}

func hasGoroutine(marker string) bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Contains(string(buf[:n]), marker)
}

// initExecution gives the id an open dialer, which TrackDialerAttempt requires:
// an attempt is counted only for an execution whose dialer is still open.
func initExecution(t *testing.T, executionID string) {
	t.Helper()
	opts := types.DefaultOptions()
	opts.ExecutionId = executionID
	require.NoError(t, Init(opts))
	t.Cleanup(func() {
		Close(executionID)
		waitForLevelDBDrain(t)
	})
}

// Another execution closing forgets the tracker of an execution that is already
// closed. A registration that arrives afterwards has no dialer to run on, so it
// is refused instead of being counted against a wait that already ended.
func TestDialerAttemptAfterTrackerForgottenIsRefused(t *testing.T) {
	first := t.Name() + "-first"
	initExecution(t, first)
	Close(first)

	second := t.Name() + "-second"
	initExecution(t, second)
	Close(second)

	finish, tracked := TrackDialerAttempt(first)
	require.False(t, tracked, "an attempt cannot be counted for an execution whose dialer is closed")
	require.Nil(t, finish)
}
