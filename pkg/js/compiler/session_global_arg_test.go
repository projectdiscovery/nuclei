package compiler

import (
	"testing"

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
