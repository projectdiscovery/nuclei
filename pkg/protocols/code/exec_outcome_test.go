package code

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// a run that finished before its deadline is a finished run, even when the
// deadline passes before its output is logged
func TestExecFuncWithOutcomeKeepsARunThatFinished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	value, err, completed := execFuncWithOutcome(ctx, func() (string, error) {
		return "patched", nil
	})
	require.True(t, completed, "a run that returned its result was reported as unfinished")
	require.Equal(t, "patched", value)
	require.NoError(t, err)

	// the deadline passes while the result is being logged: the outcome the
	// helper reported does not change
	cancel()
	require.True(t, completed)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
}

// a worker that has not produced a result when the context is done was stopped
// by it, and the worker is released only for the test to end
func TestExecFuncWithOutcomeReportsAWorkerThatIsStillRunning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	release := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		close(release)
	})

	blocked := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, completed := execFuncWithOutcome(ctx, func() (string, error) {
			close(blocked)
			<-release
			return "patched", nil
		})
		require.False(t, completed)
	}()

	<-blocked
	cancel()
	<-done
}

// an engine that is killed returns the interruption with its partial output: the
// run is a stopped run, and the partial output is not its answer
func TestExecFuncWithOutcomeTreatsAnInterruptedResultAsUnfinished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	value, err, completed := execFuncWithOutcome(ctx, func() (string, error) {
		return "partial", context.DeadlineExceeded
	})
	require.False(t, completed, "a killed run's partial output was reported as a finished run")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, "", value)
}

// an ordinary failure is a finished run: the script ran and failed, and its
// output is the run's answer
func TestExecFuncWithOutcomeKeepsAFailedScriptFinished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	value, err, completed := execFuncWithOutcome(ctx, func() (string, error) {
		return "boom", errors.New("exit status 1")
	})
	require.True(t, completed)
	require.Equal(t, "boom", value)
	require.EqualError(t, err, "exit status 1")
}

// a result that has already arrived when the context is done is the run's
// result, whichever branch the select reads first
func TestAwaitOutcomeKeepsAResultThatIsAlreadyThere(t *testing.T) {
	for i := 0; i < 100; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		results := make(chan execResult[string], 1)
		results <- execResult[string]{value: "patched"}

		result, produced := awaitOutcome(ctx, results)
		require.True(t, produced, "a result that had already arrived was dropped for the deadline")
		require.Equal(t, "patched", result.value)
	}
}

// nothing published when the context is done is a stopped run
func TestAwaitOutcomeReportsAWorkerThatDidNotPublish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, produced := awaitOutcome(ctx, make(chan execResult[string], 1))
	require.False(t, produced)
	require.Equal(t, "", result.value)
}
