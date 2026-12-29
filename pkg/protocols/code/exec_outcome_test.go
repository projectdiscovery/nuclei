package code

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/projectdiscovery/gozero/cmdexec"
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
	done := make(chan bool, 1)
	go func() {
		_, _, completed := execFuncWithOutcome(ctx, func() (string, error) {
			close(blocked)
			<-release
			return "patched", nil
		})
		done <- completed
	}()

	<-blocked
	cancel()
	require.False(t, <-done)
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

// lateWaiter is the run's context as seen by a caller scheduled only after the
// worker returned: its Done is never read first, and Err is the deadline's.
type lateWaiter struct{ context.Context }

func (lateWaiter) Done() <-chan struct{} { return nil }

// a script the deadline killed comes back from gozero with "signal: killed",
// not the context's error: when that result reaches a late caller first, the
// run is still a stopped run and its partial output is not its answer
func TestExecFuncWithOutcomeTreatsAKilledScriptAsUnfinished(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a killed process exits with code 1 on windows, not by a signal")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	value, err, completed := execFuncWithOutcome(lateWaiter{ctx}, func() (string, error) {
		cmd, err := cmdexec.NewCommand("sh", "-c", "echo partial; exec sleep 5")
		if err != nil {
			return "", err
		}
		res, err := cmd.Execute(ctx)
		return res.Stdout.String(), err
	})
	require.Error(t, err)
	require.False(t, completed, "a killed script's partial output was reported as a finished run: %v", err)
	require.Equal(t, "", value)
}

// a script that exited with its own failing code before the deadline finished:
// a caller that reads its result only after the deadline keeps it as the answer
func TestExecFuncWithOutcomeKeepsAScriptThatFailedBeforeTheDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	value, err, completed := execFuncWithOutcome(lateWaiter{ctx}, func() (string, error) {
		<-ctx.Done()
		return "partial-but-final output", errors.New("exit status 1")
	})
	require.True(t, completed, "a script that failed on its own was reported as stopped: %v", err)
	require.Equal(t, "partial-but-final output", value)
	require.EqualError(t, err, "exit status 1")
}

// the same with gozero's own error for a script that ran to its end and exited 1
func TestExecFuncWithOutcomeKeepsARealScriptThatExitedBeforeTheDeadline(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	value, err, completed := execFuncWithOutcome(lateWaiter{ctx}, func() (string, error) {
		cmd, err := cmdexec.NewCommand("sh", "-c", "echo final; exit 1")
		if err != nil {
			return "", err
		}
		res, err := cmd.Execute(context.Background())
		<-ctx.Done()
		return res.Stdout.String(), err
	})
	require.Error(t, err)
	require.True(t, completed, "a script that exited 1 before the deadline was reported as stopped: %v", err)
	require.Equal(t, "final\n", value)
}

// an engine that ends on a timeout of its own returns an error that wraps the
// deadline while the run's context is still live: the run is unfinished and the
// request returns that error instead of reporting a success
func TestStoppedRunErrorKeepsTheRunsErrorWhenTheContextIsLive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	engineErr := fmt.Errorf("sandbox command timed out: %w", context.DeadlineExceeded)
	_, err, completed := execFuncWithOutcome(ctx, func() (string, error) {
		return "partial", engineErr
	})
	require.False(t, completed)
	require.NoError(t, ctx.Err())

	stopped := stoppedRunError(ctx, err)
	require.Error(t, stopped)
	require.ErrorIs(t, stopped, context.DeadlineExceeded)
}

// a context that is done stays the error of the stop
func TestStoppedRunErrorKeepsTheContextsErrorWhenItIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	stopped := stoppedRunError(ctx, errors.New("signal: killed"))
	require.ErrorIs(t, stopped, context.Canceled)
}
