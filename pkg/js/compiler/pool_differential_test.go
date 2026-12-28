package compiler

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// pooledSource forces the pooled path without changing what the script does: a
// comment is enough, because the mode is chosen from the presence of the export
// tokens in the source text.
func pooledSource(script string) string { return "// Export\n" + script }

// runScript returns the result map a script produces.
func runScript(t *testing.T, script string) map[string]interface{} {
	t.Helper()
	compiled, err := SourceAutoMode(script, false)
	require.NoError(t, err, "compile %q", script)
	res, err := New().ExecuteWithOptions(t.Context(), compiled, NewExecuteArgs(), &ExecuteOptions{
		Source:          &script,
		TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
	})
	require.NoError(t, err, "run %q", script)
	return res.Map()
}

// resultText is the value a script produced as text, with no value and an empty
// string treated the same: a statement with nothing to return reads as one or the
// other depending on the path, and neither is a result.
func resultText(value any) string {
	if value == nil {
		return ""
	}

	return fmt.Sprint(value)
}

// A script means the same thing whether or not the pooled path runs it. The two
// paths used to differ for every script that did not itself return, because the
// pooled path wrapped the source in a function and a function body drops the
// completion value of its last statement: `1+1` was 2 on the plain path and an
// empty response with success false on the pooled one, and the mode is chosen by
// the token appearing anywhere in the text, including a comment.
func TestPooledAndPlainExecutionAgree(t *testing.T) {
	scripts := []string{
		`1+1`,
		`"abc"`,
		`var x = 2; x`,
		`var x = 1;`,
		`function f(){ return 7; } f()`,
		`function f(){ return "x"; } f()`,
		`function f(){ return [1,2]; } f()`,
		`function f(){ return {a:1}; } f()`,
		`function f(){ return false; } f()`,
		`function f(){ return null; } f()`,
	}

	for _, script := range scripts {
		plain := runScript(t, script)
		pooled := runScript(t, pooledSource(script))
		// The value is compared as text: the pooled path returns the script's
		// value as a string where the plain path keeps the Go value it exported,
		// which is a difference of type, not of result, and is not what this
		// test is for.
		require.Equal(t, resultText(plain["response"]), resultText(pooled["response"]),
			"%q must produce the same result in both paths", script)
		// Success is not asserted here: for a falsy return the pooled path reports
		// true where the plain path reports false, which is the defect fixed in
		// projectdiscovery/nuclei#9289 and not this test's subject.
	}
}

// A script that returns at the top level still runs: the wrapper is what makes
// that legal.
func TestPooledExecutionStillAcceptsATopLevelReturn(t *testing.T) {
	pooled := runScript(t, pooledSource(`return "early";`))
	require.Equal(t, "early", pooled["response"])
	require.Equal(t, true, pooled["success"])
}

// A script that exports keeps the wrapper, so what Export wrote is the output and
// the value of a trailing statement is not appended to it.
func TestPooledExecutionKeepsExportOutputAsItWas(t *testing.T) {
	res := runScript(t, `Export("pre"); 1+1`)
	require.Equal(t, "pre", res["response"])
}

// The case with no value is recorded, not just compared: a statement with
// nothing to return reads as nil on one path and an empty string on the other,
// and neither is a result nor a success.
func TestPooledAndPlainExecutionRecordNoValueTheSameWay(t *testing.T) {
	plain := runScript(t, `var x = 1;`)
	pooled := runScript(t, pooledSource(`var x = 1;`))

	require.Empty(t, resultText(plain["response"]))
	require.Empty(t, resultText(pooled["response"]))
	require.Equal(t, false, plain["success"])
	require.Equal(t, false, pooled["success"])
}

// A script that runs without the wrapper keeps its top-level let, const and class
// bindings in the runtime's lexical stash, and swapping the global object back
// does not reset it: the same script run again failed with "Identifier 'a' has
// already been declared", and a later script could read the binding. The runtime
// is not returned to the pool after such a run.
func TestPooledRuntimeIsNotReusedAfterAnUnwrappedRun(t *testing.T) {
	script := pooledSource("let a = 1; a")
	for i := range 3 {
		result := runScript(t, script)
		require.Equal(t, "1", resultText(result["response"]), "run %d of the same script", i+1)
	}

	other := runScript(t, pooledSource(`typeof a`))
	require.Equal(t, "undefined", resultText(other["response"]), "a later script must not see the binding")
}

// Whitespace or a comment between an export helper's name and its opening
// parenthesis still makes the script one that calls the helper, so it takes the
// wrapper: without it the completion value of the last statement is appended to
// what the helper wrote, and `Export ("pre"); 1+1` reads back as "pre2".
func TestExportHelperWithASpaceIsStillAnExportCall(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{name: "space", script: `Export ("pre"); 1+1`, want: "pre"},
		{name: "newline", script: "Export\n(\"pre\"); 1+1", want: "pre"},
		{name: "block comment", script: `Export/*gap*/("pre"); 1+1`, want: "pre"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := runScript(t, pooledSource(tt.script))
			require.Equal(t, tt.want, resultText(result["response"]))
		})
	}
}
