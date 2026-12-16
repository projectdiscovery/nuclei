package compiler

import (
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// A global the native scripts declare, such as to_json or bytes, is not
// configurable on the runtime a non-pooled execution gets, so redefining it is
// rejected. The argument still has to reach the script: when the rejection was
// ignored the execution read the built-in and the argument was silently lost.
func TestNonPooledExecutionReadsArgumentsNamedAfterDeclaredGlobals(t *testing.T) {
	src := `String(to_json) + "|" + String(bytes);`
	program, err := SourceAutoMode(src, false)
	require.NoError(t, err)

	builtin, err := ExecuteProgram(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{Source: &src})
	require.NoError(t, err)
	require.Contains(t, builtin.String(), "function to_json", "to_json is no longer declared by the native scripts")

	args := NewExecuteArgs()
	args.Args["to_json"] = "arg-to-json"
	args.Args["bytes"] = "arg-bytes"
	value, err := ExecuteProgram(t.Context(), program, args, &ExecuteOptions{Source: &src})
	require.NoError(t, err)
	require.Equal(t, "arg-to-json|arg-bytes", value.String(), "an argument named after a declared global was dropped")
}

// A top-level let a pooled execution leaves in goja's runtime stash outlives
// that execution, but it must not shadow an argument of the same name in a
// later execution, as it did not before executions had a global object of their
// own.
func TestPooledExecutionArgumentOverridesStaleTopLevelLet(t *testing.T) {
	runtime := createNewRuntime()
	useRuntimePool(t, runtime)

	run := func(src string, args *ExecuteArgs) ExecuteResult {
		t.Helper()
		program, err := goja.Compile("", src, false)
		require.NoError(t, err)
		result, err := New().ExecuteWithOptions(t.Context(), program, args, &ExecuteOptions{
			Source:          &src,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
		})
		require.NoError(t, err)
		return result
	}

	first := run(`let Host = "from-let"; ExportAs("host", Host); true;`, NewExecuteArgs())
	require.Equal(t, "from-let", first["host"])

	args := executeArgs(map[string]any{"Host": "from-arg"})
	second := run(`ExportAs("host", Host); true;`, args)
	require.Equal(t, "from-arg", second["host"], "a stale top-level let from an earlier execution shadowed the argument")
}
