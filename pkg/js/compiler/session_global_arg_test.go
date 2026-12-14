package compiler

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// A name the runtime's own scripts declared with var is not configurable, so
// redefining it fails. The argument still has to reach the script: without the
// fallback the execution reads the built-in and the arg is silently dropped.
func TestDefineExecutionGlobalWritesANonConfigurableName(t *testing.T) {
	t.Parallel()

	runtime := goja.New()
	_, err := runtime.RunString(`var to_json = function () { return "builtin"; }; true;`)
	require.NoError(t, err)

	defineExecutionGlobal(runtime, "to_json", "from-arg")

	require.Equal(t, "from-arg", runtime.Get("to_json").Export())
}
