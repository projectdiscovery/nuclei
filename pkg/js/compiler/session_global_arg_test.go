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

func runPooledScript(t *testing.T, src string, args *ExecuteArgs) ExecuteResult {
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

// Cleanup restores a stale lexical binding an argument overrode, but it must
// not replace a lexical binding the execution declared itself.
func TestPooledExecutionCleanupKeepsDeclaredLexicalBinding(t *testing.T) {
	runtime := createNewRuntime()
	useRuntimePool(t, runtime)

	first := runPooledScript(t, `let to_json = "custom"; ExportAs("type", typeof to_json); true;`,
		executeArgs(map[string]any{"to_json": "arg"}))
	require.Equal(t, "string", first["type"])

	second := runPooledScript(t, `ExportAs("type", typeof to_json); true;`, NewExecuteArgs())
	require.Equal(t, "string", second["type"], "cleanup replaced the execution's lexical binding")
}

// Cleanup restores a stale lexical binding an argument overrode only while the
// argument still holds it, so a write the script made to that binding survives.
func TestPooledExecutionCleanupKeepsScriptWriteToStaleLet(t *testing.T) {
	runtime := createNewRuntime()
	useRuntimePool(t, runtime)

	first := runPooledScript(t, `let Host = "old"; ExportAs("host", Host); true;`, NewExecuteArgs())
	require.Equal(t, "old", first["host"])

	second := runPooledScript(t, `ExportAs("before", Host); Host = "written"; ExportAs("after", Host); true;`,
		executeArgs(map[string]any{"Host": "from-arg"}))
	require.Equal(t, "from-arg", second["before"])
	require.Equal(t, "written", second["after"])

	third := runPooledScript(t, `ExportAs("host", Host); true;`, NewExecuteArgs())
	require.Equal(t, "written", third["host"], "cleanup replaced a lexical binding the script wrote")
}

// Cleanup must not assign back to a property the script replaced with an
// accessor, which would run the script's setter after the execution returned.
func TestPooledExecutionCleanupSkipsGlobalSetter(t *testing.T) {
	runtime := createNewRuntime()
	useRuntimePool(t, runtime)

	src := `Object.defineProperty(globalThis, "to_json", { configurable: true, set: function(v) { Export("|setter"); } }); Export("body"); true;`
	result := runPooledScript(t, src, executeArgs(map[string]any{"to_json": "arg"}))
	require.Equal(t, "bodytrue", result["response"], "cleanup invoked the script-defined setter")
}

// An argument named globalThis binds the global as an own property, and has to
// keep the non-enumerable attribute the execution global already had.
func TestPooledExecutionArgumentNamedGlobalThisStaysHidden(t *testing.T) {
	runtime := createNewRuntime()
	useRuntimePool(t, runtime)

	src := `var g = (function() { return this; })();
		var desc = Object.getOwnPropertyDescriptor(g, "globalThis");
		ExportAs("enumerable", String(desc.enumerable));
		ExportAs("value", String(g.globalThis));
		true;`
	result := runPooledScript(t, src, executeArgs(map[string]any{"globalThis": "arg-global"}))
	require.Equal(t, "false", result["enumerable"], "the globalThis argument became enumerable")
	require.Equal(t, "arg-global", result["value"])
}
