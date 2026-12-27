package code

import (
	"context"
	"errors"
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
	// a local engine whose command the deadline killed returns the command's
	// own error ("signal: killed"), not the context's: a failure that comes
	// back once the context is done is the stop, and its output is partial
	if interrupted(result.err) || (result.err != nil && ctx.Err() != nil) {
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
