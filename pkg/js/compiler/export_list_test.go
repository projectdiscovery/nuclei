package compiler_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// ExportAsList keeps the elements of the array a script exported, so a protocol
// can emit one event per element. Export and ExportAs keep flattening their
// value into a string, which is what every existing template relies on.
func TestExportAsListKeepsTheElements(t *testing.T) {
	t.Parallel()

	script := `
		const users = [{name: "a"}, {name: "b"}];
		ExportAsList("users", users);
		ExportAs("flattened", users);
		Export("count: 2");
		true;
	`
	program, err := compiler.SourceAutoMode(script, false)
	require.NoError(t, err)

	opts := &compiler.ExecuteOptions{
		ExecutionId:     t.Name(),
		Source:          &script,
		TimeoutVariants: types.NewTimeoutVariant(5),
	}
	result, err := compiler.New().ExecuteWithOptions(t.Context(), program, compiler.NewExecuteArgs(), opts)
	require.NoError(t, err)

	lists := result.ExportedLists()
	require.Len(t, lists, 1)
	require.Len(t, lists["users"], 2)
	require.Equal(t, map[string]interface{}{"name": "a"}, lists["users"][0])
	require.Equal(t, map[string]interface{}{"name": "b"}, lists["users"][1])

	flattened, ok := result["flattened"].(string)
	require.True(t, ok, "ExportAs must keep exporting a string, got %T", result["flattened"])
	require.Contains(t, flattened, "a")
	require.Contains(t, flattened, "b")
	require.Contains(t, result["response"], "count: 2")
}

// A value with no elements cannot become one event per element, so the export
// fails where the script made the mistake instead of silently emitting one
// event for the whole value.
func TestExportAsListRejectsANonArray(t *testing.T) {
	t.Parallel()

	script := `
		ExportAsList("users", "not an array");
		true;
	`
	program, err := compiler.SourceAutoMode(script, false)
	require.NoError(t, err)

	opts := &compiler.ExecuteOptions{
		ExecutionId:     t.Name(),
		Source:          &script,
		TimeoutVariants: types.NewTimeoutVariant(5),
	}
	_, err = compiler.New().ExecuteWithOptions(t.Context(), program, compiler.NewExecuteArgs(), opts)
	require.ErrorContains(t, err, "ExportAsList expects an array")
}

// A list exported under the response key has to reach the protocol as a list:
// the protocol refuses that key before it emits anything, and overwriting the
// registration with the script's scalar export would hide the list and let the
// run report a success.
func TestExportAsListKeepsAReservedKeyForTheProtocolToReject(t *testing.T) {
	t.Parallel()

	script := `
		ExportAsList("response", ["a", "b"]);
		Export("ok");
		true;
	`
	program, err := compiler.SourceAutoMode(script, false)
	require.NoError(t, err)

	opts := &compiler.ExecuteOptions{
		ExecutionId:     t.Name(),
		Source:          &script,
		TimeoutVariants: types.NewTimeoutVariant(5),
	}
	result, err := compiler.New().ExecuteWithOptions(t.Context(), program, compiler.NewExecuteArgs(), opts)
	require.NoError(t, err)

	lists := result.ExportedLists()
	require.Len(t, lists["response"], 2, "the list survives for the protocol to reject")
}

// The success key is reserved too: the compiler must keep the list so the
// protocol rejects it, and the kept list is not a successful result.
func TestExportAsListKeepsTheSuccessKeyForTheProtocolToReject(t *testing.T) {
	t.Parallel()

	script := `
		ExportAsList("success", ["a", "b"]);
		Export("ok");
		return true;
	`
	program, err := compiler.SourceAutoMode(script, false)
	require.NoError(t, err)

	opts := &compiler.ExecuteOptions{
		ExecutionId:     t.Name(),
		Source:          &script,
		TimeoutVariants: types.NewTimeoutVariant(5),
	}
	result, err := compiler.New().ExecuteWithOptions(t.Context(), program, compiler.NewExecuteArgs(), opts)
	require.NoError(t, err)

	require.Len(t, result.ExportedLists()["success"], 2, "the list survives for the protocol to reject")
	require.False(t, result.GetSuccess(), "a list exported under success is not a successful result")
}

// A value the event encoder cannot write is refused where the script exported
// it, rather than reaching a caller that formats the list itself: the code
// protocol's pre-condition stringifies an export with types.ToString, and a
// value the encoder cannot walk would take that formatting down with it.
func TestExportAsListRejectsAValueTheEncoderCannotWrite(t *testing.T) {
	t.Parallel()

	script := `
		const node = {};
		node.self = node;
		ExportAsList("users", [node]);
		true;
	`
	program, err := compiler.SourceAutoMode(script, false)
	require.NoError(t, err)

	opts := &compiler.ExecuteOptions{
		ExecutionId:     t.Name(),
		Source:          &script,
		TimeoutVariants: types.NewTimeoutVariant(5),
	}
	_, err = compiler.New().ExecuteWithOptions(t.Context(), program, compiler.NewExecuteArgs(), opts)
	require.ErrorContains(t, err, "cannot export an element the event encoder cannot write")
}
