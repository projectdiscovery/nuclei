package protocolstate

import (
	"errors"
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

// a script that recurses without end is stopped with an error instead of
// growing the process until it is killed
func TestRunProgramStopsADeepRecursion(t *testing.T) {
	vm := NewJSRuntime()
	program, err := goja.Compile("deep.js", `
		function down(n) { return down(n + 1) + 1; }
		Export(down(0));
	`, false)
	require.NoError(t, err)

	_, err = RunProgram(vm, program)
	require.Error(t, err)
	var overflow *goja.StackOverflowError
	require.ErrorAs(t, err, &overflow, "the recursion was not stopped as a stack overflow: %v", err)
}

// a panic raised inside the runtime is returned as an error, and an error the
// runtime already returned keeps its own message
func TestRunProgramReturnsAPanicAsAnError(t *testing.T) {
	vm := NewJSRuntime()
	require.NoError(t, vm.Set("boom", func() { panic("native failure") }))
	program, err := goja.Compile("boom.js", `Export(boom());`, false)
	require.NoError(t, err)

	_, err = RunProgram(vm, program)
	require.Error(t, err)

	broken, err := goja.Compile("broken.js", `Export(undefinedFunction());`, false)
	require.NoError(t, err)
	_, err = RunProgram(NewJSRuntime(), broken)
	require.Error(t, err)
	require.Contains(t, err.Error(), "undefinedFunction")
}

// a thrown value whose own reading throws is reported as text: the runtime reads
// the value to describe the exception, and a Proxy trap or a getter in it runs at
// that moment, so a script could otherwise crash the process from the handler
// that is meant to stop it
func TestScriptErrorSurvivesAThrowWhoseValueCannotBeRead(t *testing.T) {
	vm := NewJSRuntime()
	program, err := goja.Compile("proxy.js", `
		var p = new Proxy({}, { getPrototypeOf() { throw p } });
		throw p;
	`, false)
	require.NoError(t, err)

	var runErr error
	require.NotPanics(t, func() { _, runErr = RunProgram(vm, program) })
	require.Error(t, runErr)

	require.NotPanics(t, func() { _ = runErr.Error() })
	require.NotEmpty(t, runErr.Error())
}

// the exception stays matchable, and rendering the error that stands for it never
// runs the script again, whichever goroutine does the rendering
func TestScriptErrorKeepsAThrownObjectFromRunningAgain(t *testing.T) {
	vm := NewJSRuntime()
	program, err := goja.Compile("throw.js", `throw { toString() { throw this } };`, false)
	require.NoError(t, err)

	_, err = RunProgram(vm, program)
	require.Error(t, err)

	var exception *goja.Exception
	require.ErrorAs(t, err, &exception, "the exception is still matchable: %v", err)

	var wrapped error
	require.NotPanics(t, func() {
		wrapped = errkit.Append(errkit.Wrapf(err, "pre-condition failed"))
		_ = wrapped.Error()
	})
	require.Contains(t, wrapped.Error(), "pre-condition failed")
}

// the bound a recursion hit is named in the error after it is wrapped, because
// errkit renders the innermost error it can reach
func TestScriptErrorKeepsTheCallDepthTextThroughErrkit(t *testing.T) {
	vm := NewJSRuntime()
	program, err := goja.Compile("deep.js", `
		function down(n) { return down(n + 1) + 1; }
		Export(down(0));
	`, false)
	require.NoError(t, err)

	_, err = RunProgram(vm, program)
	require.Error(t, err)

	var wrapped error
	require.NotPanics(t, func() { wrapped = errkit.Wrapf(err, "failed to execute flow") })
	require.Contains(t, wrapped.Error(), "javascript call depth exceeded 4096 frames")
}

// a Go error a script throws stays matchable through the error the runtime
// reports: it is a Go value, and reading it runs no script code
func TestScriptErrorKeepsAThrownGoErrorMatchable(t *testing.T) {
	sentinel := errors.New("sentinel")
	vm := NewJSRuntime()
	require.NoError(t, vm.Set("boom", func(goja.FunctionCall) goja.Value {
		return vm.NewGoError(sentinel)
	}))
	program, err := goja.Compile("boom.js", `throw boom()`, false)
	require.NoError(t, err)

	_, err = RunProgram(vm, program)
	require.Error(t, err)
	require.ErrorIs(t, err, sentinel, "the Go error the script threw is no longer matchable")
}

// an interruption raised while an error's text is rendered is the reason the run
// stopped, not text: it is handed back as itself so a caller can still match it
func TestRenderTextReportsAnInterruption(t *testing.T) {
	interrupted := &goja.InterruptedError{}
	text, raised := renderText(func() string { panic(interrupted) }, "fallback")
	require.Equal(t, "fallback", text)
	require.Same(t, interrupted, raised)

	text, raised = renderText(func() string { return "text" }, "fallback")
	require.Equal(t, "text", text)
	require.Nil(t, raised)
}
