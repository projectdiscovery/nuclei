package compiler

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// The value a script returns is exported in the goroutine that ran it. A
// getter on that value is script code: it can throw, and before this it threw
// from the caller's goroutine, outside both the recover and the execution
// timeout, and took the nuclei process down.
func TestResultGetterCannotTakeTheProcessDown(t *testing.T) {
	src := `({ get x() { throw new Error('boom') } })`
	program, err := SourceAutoMode(src, false)
	require.NoError(t, err)

	result, err := New().ExecuteWithOptions(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{Source: &src})
	require.Error(t, err)
	require.Contains(t, err.Error(), "boom")
	require.Contains(t, result["error"], "boom")
}

// A pooled script's returned value is exported as well, and the export runs
// under the same recover.
func TestPooledResultGetterCannotTakeTheProcessDown(t *testing.T) {
	src := `Export(1); return ({ get x() { throw new Error('boom') } });`
	program, err := SourceAutoMode(src, false)
	require.NoError(t, err)

	result, err := New().ExecuteWithOptions(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{Source: &src})
	require.Error(t, err)
	require.Contains(t, err.Error(), "boom")
	require.Contains(t, result["error"], "boom")
}

// A getter that never returns is stopped by the execution deadline, because
// the export is still inside the goroutine the interrupt reaches.
func TestResultGetterIsStoppedByTheExecutionTimeout(t *testing.T) {
	timeout := 300 * time.Millisecond
	src := `({ get x() { while (true) {} } })`
	program, err := SourceAutoMode(src, false)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := New().ExecuteWithOptions(ctx, program, NewExecuteArgs(), &ExecuteOptions{Source: &src})
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(timeout * 10):
		t.Fatal("the execution did not stop a getter on the script's result")
	}
}

// A getter that recurses past the call stack bound is reported as the bound it
// hit, not only as a position in the script.
func TestRecursiveResultGetterNamesTheCallDepthBound(t *testing.T) {
	src := `({ get x() { return this.x } })`
	program, err := SourceAutoMode(src, false)
	require.NoError(t, err)

	_, err = New().ExecuteWithOptions(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{Source: &src})
	require.Error(t, err)
	require.Contains(t, err.Error(), "javascript call depth exceeded 4096 frames")
}

// a script that throws a value whose own text cannot be read is an error, not a
// crash: the exception's text is taken in the goroutine that ran the script
func TestThrownValueWithoutTextIsAnError(t *testing.T) {
	for name, src := range map[string]string{
		"no toString":        `throw Object.create(null)`,
		"toString throws":    `({ get x() { throw { toString() { throw this } } } })`,
		"thrown object self": `throw { toString() { throw this } }`,
	} {
		t.Run(name, func(t *testing.T) {
			program, err := SourceAutoMode(src, false)
			require.NoError(t, err)
			result, err := New().ExecuteWithOptions(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{Source: &src})
			require.Error(t, err)
			require.NotEmpty(t, result["error"])
		})
	}
}

// a Go failure inside a function the script calls is reported as the error it
// is, and does not take the process down either
func TestGoFailureInAScriptIsAnError(t *testing.T) {
	src := `boom()`
	program, err := SourceAutoMode(src, false)
	require.NoError(t, err)
	_, err = New().ExecuteWithOptions(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{
		Source: &src,
		Callback: func(runtime *goja.Runtime) error {
			return runtime.Set("boom", func() {
				var p *struct{ A int }
				_ = p.A
			})
		},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "nil pointer dereference")
}
