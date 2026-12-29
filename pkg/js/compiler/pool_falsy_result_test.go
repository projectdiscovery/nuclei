package compiler

import (
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestPooledFalsyReturnPreservesSuccessAndValue(t *testing.T) {
	run := func(t *testing.T, script string) ExecuteResult {
		t.Helper()
		compiled, err := SourceAutoMode(script, false)
		require.NoError(t, err)
		res, err := New().ExecuteWithOptions(t.Context(), compiled, NewExecuteArgs(), &ExecuteOptions{
			Source:          &script,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
		})
		require.NoError(t, err)
		return res
	}

	assertBigIntZero := func(t *testing.T, got any) {
		t.Helper()
		bi, ok := got.(*big.Int)
		require.True(t, ok, "expected *big.Int, got %T (%v)", got, got)
		require.Zero(t, bi.Sign())
	}

	assertNaN := func(t *testing.T, got any) {
		t.Helper()
		f, ok := got.(float64)
		require.True(t, ok, "expected float64, got %T (%v)", got, got)
		require.True(t, math.IsNaN(f), "expected NaN, got %v", f)
	}

	assertNegZero := func(t *testing.T, got any) {
		t.Helper()
		f, ok := got.(float64)
		require.True(t, ok, "expected float64, got %T (%v)", got, got)
		require.Equal(t, 0.0, f)
		require.True(t, math.Signbit(f), "expected negative zero, got %v", f)
	}

	cases := []struct {
		name      string
		pooled    string
		nonPooled string
		wantTag   string
		checkResp func(t *testing.T, got any)
		// pooledResp, when set, is the response the pooled script must give:
		// output written with Export stays in it
		pooledResp any
	}{
		{
			name:      "false with ExportAs",
			pooled:    `ExportAs("tag", "v"); return false;`,
			nonPooled: `false;`,
			wantTag:   "v",
			checkResp: func(t *testing.T, got any) { require.Equal(t, false, got) },
		},
		{
			name:      "zero with ExportAs",
			pooled:    `ExportAs("tag", "v"); return 0;`,
			nonPooled: `0;`,
			wantTag:   "v",
			checkResp: func(t *testing.T, got any) { require.Equal(t, int64(0), got) },
		},
		{
			name:      "negative zero with ExportAs",
			pooled:    `ExportAs("tag", "v"); return -0;`,
			nonPooled: `-0;`,
			wantTag:   "v",
			checkResp: assertNegZero,
		},
		{
			name:      "NaN with ExportAs",
			pooled:    `ExportAs("tag", "v"); return NaN;`,
			nonPooled: `NaN;`,
			wantTag:   "v",
			checkResp: assertNaN,
		},
		{
			name:      "0n with ExportAs",
			pooled:    `ExportAs("tag", "v"); return 0n;`,
			nonPooled: `0n;`,
			wantTag:   "v",
			checkResp: assertBigIntZero,
		},
		{
			name:      "empty string with ExportAs",
			pooled:    `ExportAs("tag", "v"); return "";`,
			nonPooled: `"";`,
			wantTag:   "v",
			checkResp: func(t *testing.T, got any) { require.Equal(t, "", got) },
		},
		{
			name:      "false with Export only in comment",
			pooled:    "// Export check\nreturn false;",
			nonPooled: `false;`,
			checkResp: func(t *testing.T, got any) { require.Equal(t, false, got) },
		},
		{
			name:      "false with Export in untaken branch",
			pooled:    `if (false) { Export("never"); } return false;`,
			nonPooled: `false;`,
			checkResp: func(t *testing.T, got any) { require.Equal(t, false, got) },
		},
		{
			name:      "fulfilled falsy promise with ExportAs",
			pooled:    `ExportAs("tag", "v"); return Promise.resolve(false);`,
			nonPooled: `Promise.resolve(false);`,
			wantTag:   "v",
			checkResp: func(t *testing.T, got any) { require.Equal(t, false, got) },
		},
		{
			name:       "false after Export",
			pooled:     `Export("diag"); return false;`,
			nonPooled:  `false;`,
			checkResp:  func(t *testing.T, got any) { require.Equal(t, false, got) },
			pooledResp: "diagfalse",
		},
		{
			name:       "zero after Export",
			pooled:     `Export("diag"); return 0;`,
			nonPooled:  `0;`,
			checkResp:  func(t *testing.T, got any) { require.Equal(t, int64(0), got) },
			pooledResp: "diag0",
		},
		{
			name:       "NaN after Export",
			pooled:     `Export("diag"); return NaN;`,
			nonPooled:  `NaN;`,
			checkResp:  assertNaN,
			pooledResp: "diagNaN",
		},
		{
			name:       "0n after Export",
			pooled:     `Export("diag"); return 0n;`,
			nonPooled:  `0n;`,
			checkResp:  assertBigIntZero,
			pooledResp: `diag"0"`,
		},
		{
			name:       "empty string after Export",
			pooled:     `Export("diag"); return "";`,
			nonPooled:  `"";`,
			checkResp:  func(t *testing.T, got any) { require.Equal(t, "", got) },
			pooledResp: "diag",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonPooledRes := run(t, tc.nonPooled)
			require.False(t, nonPooledRes.GetSuccess(), "non-pooled baseline should be falsy")
			tc.checkResp(t, nonPooledRes["response"])

			pooledRes := run(t, tc.pooled)
			require.False(t, pooledRes.GetSuccess(), "pooled falsy return must not flip success to true")
			if tc.pooledResp != nil {
				require.Equal(t, tc.pooledResp, pooledRes["response"], "exported output must stay in response")
			} else {
				tc.checkResp(t, pooledRes["response"])
			}
			if tc.wantTag != "" {
				require.Equal(t, tc.wantTag, pooledRes["tag"])
			}
		})
	}

	t.Run("ExecuteProgram preserves falsy goja value", func(t *testing.T) {
		src := `ExportAs("tag", "v"); return false;`
		prog, err := SourceAutoMode(src, false)
		require.NoError(t, err)
		val, err := ExecuteProgram(t.Context(), prog, NewExecuteArgs(), &ExecuteOptions{
			Source:          &src,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
		})
		require.NoError(t, err)
		require.False(t, val.ToBoolean())
		require.Equal(t, false, val.Export())
	})
}

func TestPooledNullUndefinedAndTruthyReturns(t *testing.T) {
	cases := []struct {
		name        string
		script      string
		wantSuccess bool
		wantResp    any
		wantTag     string
	}{
		{
			name:        "ExportAs with implicit undefined",
			script:      `ExportAs("tag", "v");`,
			wantSuccess: false,
			wantResp:    "",
			wantTag:     "v",
		},
		{
			name:        "ExportAs with explicit null",
			script:      `ExportAs("tag", "v"); return null;`,
			wantSuccess: false,
			wantResp:    "",
			wantTag:     "v",
		},
		{
			name:        "ExportAs with explicit undefined",
			script:      `ExportAs("tag", "v"); return undefined;`,
			wantSuccess: false,
			wantResp:    "",
			wantTag:     "v",
		},
		{
			name:        "Export with implicit undefined",
			script:      `Export("ok");`,
			wantSuccess: true,
			wantResp:    "ok",
		},
		{
			name:        "Export with bare return",
			script:      `Export("ok"); return;`,
			wantSuccess: true,
			wantResp:    "ok",
		},
		{
			name:        "Export with explicit null",
			script:      `Export("ok"); return null;`,
			wantSuccess: true,
			wantResp:    "ok",
		},
		{
			name:        "Export false argument with implicit undefined",
			script:      `Export(false);`,
			wantSuccess: true,
			wantResp:    "false",
		},
		{
			name:        "Export with truthy return",
			script:      `Export("ok"); return 1;`,
			wantSuccess: true,
			wantResp:    "ok1",
		},
		{
			name:        "ExportAs with true return",
			script:      `ExportAs("tag", "v"); return true;`,
			wantSuccess: true,
			wantResp:    "true",
			wantTag:     "v",
		},
		{
			name:        "ExportAs with numeric truthy return",
			script:      `ExportAs("tag", "v"); return 1;`,
			wantSuccess: true,
			wantResp:    "1",
			wantTag:     "v",
		},
		{
			name:        "ExportAs with string truthy return",
			script:      `ExportAs("tag", "v"); return "ok";`,
			wantSuccess: true,
			wantResp:    "ok",
			wantTag:     "v",
		},
		{
			name:        "ExportAs with empty object return",
			script:      `ExportAs("tag", "v"); return {};`,
			wantSuccess: true,
			wantResp:    "map[]",
			wantTag:     "v",
		},
		{
			name:        "ExportAs with empty array return",
			script:      `ExportAs("tag", "v"); return [];`,
			wantSuccess: true,
			wantResp:    "[]",
			wantTag:     "v",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			compiled, err := SourceAutoMode(tc.script, false)
			require.NoError(t, err)
			res, err := New().ExecuteWithOptions(t.Context(), compiled, NewExecuteArgs(), &ExecuteOptions{
				Source:          &tc.script,
				TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
			})
			require.NoError(t, err)
			require.Equal(t, tc.wantSuccess, res.GetSuccess())
			require.Equal(t, tc.wantResp, res["response"])
			if tc.wantTag != "" {
				require.Equal(t, tc.wantTag, res["tag"])
			}
		})
	}

	t.Run("non-IIFE Export completion value null keeps buffer", func(t *testing.T) {
		src := `Export("ok");`
		prog, err := goja.Compile("", src, false)
		require.NoError(t, err)
		res, err := New().ExecuteWithOptions(t.Context(), prog, NewExecuteArgs(), &ExecuteOptions{
			Source:          &src,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
		})
		require.NoError(t, err)
		require.True(t, res.GetSuccess())
		require.Equal(t, "ok", res["response"])
	})
}
