package code

import (
	"context"
	"errors"
	"os/exec"

	"github.com/projectdiscovery/utils/errkit"
)

// execResult is what a worker produced, sent once it returns.
type execResult[T any] struct {
	value T
	err   error
}

// execFuncWithOutcome runs fn and reports whether fn's result is the run's
// answer, rather than the run being stopped before it produced one.
//
// The outcome cannot be read from the context afterwards: a worker that returns
// its result as the deadline expires leaves ctx.Err() non-nil, and the caller
// then cannot tell a finished run from one the deadline stopped. A result that
// is already there when the context is done is the run's result, and a result
// that carries the interruption itself, which is what an engine returns when its
// command is killed, is a stopped run: the output it carries is partial.
//
// fn must not cancel the context it is given: a cancellation from inside the
// worker is the run stopping itself, and the helper reports it as a stop unless
// the result arrived first.
func execFuncWithOutcome[T any](ctx context.Context, fn func() (T, error)) (T, error, bool) {
	results := make(chan execResult[T], 1)
	go func() {
		value, err := fn()
		results <- execResult[T]{value: value, err: err}
	}()

	result, produced := awaitOutcome(ctx, results)
	if !produced {
		var zero T
		return zero, ctx.Err(), false
	}
	if interrupted(result.err) || killedByDeadline(ctx, result.err) {
		var zero T
		return zero, result.err, false
	}
	return result.value, result.err, true
}

// awaitOutcome waits for the worker's result or for the context to be done, and
// reports whether a result was produced. A result that has already arrived when
// the context is done is the run's result.
func awaitOutcome[T any](ctx context.Context, results <-chan execResult[T]) (execResult[T], bool) {
	select {
	case result := <-results:
		return result, true
	case <-ctx.Done():
		select {
		case result := <-results:
			return result, true
		default:
			return execResult[T]{}, false
		}
	}
}

// interrupted reports whether err is the run being stopped rather than the
// script failing on its own: an engine whose command is killed returns the
// context's error, and the output it carries is partial.
func interrupted(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// killedByDeadline reports whether err is a local command the deadline killed:
// gozero returns the command's own error ("signal: killed"), not the context's.
// Only a command ended by a signal once the context is done counts: a script
// that exited with its own failing code is a finished run, and its output is
// its answer.
func killedByDeadline(ctx context.Context, err error) bool {
	if ctx.Err() == nil {
		return false
	}
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == -1
}

// stoppedRunError is the error of a run that never finished: the context's when
// it is done, and the run's own otherwise. An engine with a timeout of its own
// (the docker sandbox) can end first with an error that wraps the deadline while
// the context is still live, and wrapping the nil context error would report
// the failed run as a success.
func stoppedRunError(ctx context.Context, runErr error) error {
	cause := ctx.Err()
	if cause == nil {
		cause = runErr
	}
	return errkit.Wrap(cause, "code execution stopped before the script finished")
}
