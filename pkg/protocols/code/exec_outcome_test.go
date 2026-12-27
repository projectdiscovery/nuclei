package code

import (
	"context"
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

// a result that has already arrived when the context is done is the run's
// result: the two are not told apart by reading the context afterwards
func TestOutcomeWhenDoneKeepsAResultThatIsAlreadyThere(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	results := make(chan execResult[string], 1)
	results <- execResult[string]{value: "patched"}

	value, err, completed := outcomeWhenDone(ctx, results, "")
	require.True(t, completed, "a result that had already arrived was dropped for the deadline")
	require.Equal(t, "patched", value)
	require.NoError(t, err)
}

// a worker that has not produced a result when the context is done was stopped
// by it
func TestOutcomeWhenDoneReportsAWorkerThatDidNotFinish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	value, err, completed := outcomeWhenDone(ctx, make(chan execResult[string], 1), "")
	require.False(t, completed)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, "", value)
}
