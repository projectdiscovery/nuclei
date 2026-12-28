package compiler

import (
	"fmt"
	"os"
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

// A script means the same thing whether or not the pooled path runs it. The two
// paths differ today for every script that does not itself return: the pooled
// path wraps the source in a function, so the completion value of the last
// statement is not the result and a statement without a value becomes an empty
// string rather than undefined. The table pins each divergence found so far with
// its reason, and fails when one of them stops diverging, so the list cannot rot.
func TestPooledAndPlainExecutionAgree(t *testing.T) {
	// A diagnostic while the divergence is open: it fails on purpose and would
	// turn CI red on every unrelated change. Run it with the variable set.
	if os.Getenv("NUCLEI_JS_DIFFERENTIAL") == "" {
		t.Skip("set NUCLEI_JS_DIFFERENTIAL=1 to compare the two execution paths")
	}
	diverging := map[string]string{
		`1+1`:                               "the completion value of the last statement is dropped by the pooled wrapper",
		`"abc"`:                             "the completion value of the last statement is dropped by the pooled wrapper",
		`var x = 2; x`:                      "the completion value of the last statement is dropped by the pooled wrapper",
		`function f(){ return 7; } f()`:     "a call's value is dropped unless the script itself returns",
		`function f(){ return "x"; } f()`:   "a call's value is dropped unless the script itself returns",
		`function f(){ return [1,2]; } f()`: "a call's value is dropped unless the script itself returns",
		`var x = 1;`:                        "a statement with no value is an empty string rather than undefined",
	}

	for script, reason := range diverging {
		plain := runScript(t, script)
		pooled := runScript(t, pooledSource(script))
		require.NotEqual(t, plain, pooled, "%q no longer diverges (%s): remove its entry from the table", script, reason)
		t.Logf("diverges as recorded (%s): %q plain=%v pooled=%v", reason, script, plain, pooled)
	}
}

// The divergence in its smallest form, so the fix has a target that does not
// depend on the table above.
func TestPooledExecutionKeepsTheCompletionValue(t *testing.T) {
	if os.Getenv("NUCLEI_JS_DIFFERENTIAL") == "" {
		t.Skip("set NUCLEI_JS_DIFFERENTIAL=1 to compare the two execution paths")
	}
	plain := runScript(t, `1+1`)
	pooled := runScript(t, pooledSource(`1+1`))
	require.Equal(t, fmt.Sprint(plain["response"]), fmt.Sprint(pooled["response"]),
		"a script that ends on an expression returns that value in both paths")
}
