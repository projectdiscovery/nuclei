package code

import "context"

// execResult is what a worker produced, sent once it returns.
type execResult[T any] struct {
	value T
	err   error
}

// execFuncWithOutcome runs fn and reports whether fn's result is what it
// returned, rather than the context's error.
//
// The outcome cannot be read from the context afterwards: a worker that returns
// its result as the deadline expires leaves ctx.Err() non-nil, and the caller
// then cannot tell a finished run from one the deadline stopped. A result that
// is already there when the context is done is the run's result.
func execFuncWithOutcome[T any](ctx context.Context, fn func() (T, error)) (T, error, bool) {
	results := make(chan execResult[T], 1)
	go func() {
		value, err := fn()
		results <- execResult[T]{value: value, err: err}
	}()

	var zero T
	select {
	case result := <-results:
		return result.value, result.err, true
	case <-ctx.Done():
		return outcomeWhenDone(ctx, results, zero)
	}
}

// outcomeWhenDone decides a run whose context was done while its worker was
// running: a result that has already arrived is the run's result, and a worker
// that has not produced one was stopped by the context.
func outcomeWhenDone[T any](ctx context.Context, results <-chan execResult[T], zero T) (T, error, bool) {
	select {
	case result := <-results:
		return result.value, result.err, true
	default:
		return zero, ctx.Err(), false
	}
}
