package protocolstate

import (
	"testing"

	"github.com/projectdiscovery/goja"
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
