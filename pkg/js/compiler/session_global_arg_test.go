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

	third := run(`ExportAs("host", Host); true;`, NewExecuteArgs())
	require.Equal(t, "from-let", third["host"], "an argument stayed in the runtime's lexical stash")
}

// __proto__ is an accessor on Object.prototype, so assigning it as a global
// would change the execution's prototype instead of binding the argument and
// hiding the runtime's globals. It has to stay a plain own property.
func TestPooledExecutionBindsArgumentNamedProto(t *testing.T) {
	runtime := createNewRuntime()
	useRuntimePool(t, runtime)

	src := `ExportAs("object", typeof Object); ExportAs("to_json", typeof to_json); ExportAs("proto", String(__proto__)); true;`
	program, err := goja.Compile("", src, false)
	require.NoError(t, err)
	args := executeArgs(map[string]any{"__proto__": "arg-proto"})
	result, err := New().ExecuteWithOptions(t.Context(), program, args, &ExecuteOptions{
		Source:          &src,
		TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
	})
	require.NoError(t, err)
	require.Equal(t, "function", result["object"], "binding __proto__ replaced the execution's prototype")
	require.Equal(t, "function", result["to_json"], "binding __proto__ hid the runtime's globals")
	require.Equal(t, "arg-proto", result["proto"])
}
