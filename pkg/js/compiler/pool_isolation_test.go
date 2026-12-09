package compiler

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func mustCompileAuto(t *testing.T, src string) *goja.Program {
	t.Helper()
	prog, err := SourceAutoMode(src, false)
	require.NoError(t, err)
	return prog
}

func executeArgs(values map[string]any) *ExecuteArgs {
	args := NewExecuteArgs()
	for k, v := range values {
		args.Args[k] = v
	}
	return args
}

// TestPooledExecutionIsolatesGlobalsPrototypesAndBuiltins verifies that pooled
// executions never return runtimes to gojapool and isolate undeclared globals,
// prototype mutations, require modules, and shadowed built-ins.
func TestPooledExecutionIsolatesGlobalsPrototypesAndBuiltins(t *testing.T) {
	var created atomic.Int64
	previousPool := gojapool
	gojapool = &sync.Pool{
		New: func() any {
			created.Add(1)
			return createNewRuntime()
		},
	}
	t.Cleanup(func() { gojapool = previousPool })

	c := New()
	execOpts := func(src string, cb func(*goja.Runtime) error) *ExecuteOptions {
		s := src
		return &ExecuteOptions{
			Source:          &s,
			Callback:        cb,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
		}
	}

	poisonSrc := `leakedGlobal = "tenant-a-secret"; Object.prototype.pollutedProp = "from-tenant-a"; globalThis[Symbol.for("nuclei.leak")] = "sym-secret"; require("nuclei/http").tamperedProp = "from-tenant-a"; ExportAs("arg_bytes", String(bytes)); ExportAs("arg_to_json", String(to_json)); true;`
	poisonArgs := executeArgs(map[string]any{
		"bytes": "shadowed-bytes", "structs": "shadowed-structs",
		"log": "shadowed-log", "to_json": "shadowed-to_json", "atob": "shadowed-atob",
	})

	var poisonRT *goja.Runtime
	res1, err := c.ExecuteWithOptions(t.Context(), mustCompileAuto(t, poisonSrc), poisonArgs, execOpts(poisonSrc, func(rt *goja.Runtime) error {
		poisonRT = rt
		return nil
	}))
	require.NoError(t, err)
	require.NotNil(t, poisonRT)
	require.Equal(t, "shadowed-bytes", res1["arg_bytes"])
	require.Equal(t, "shadowed-to_json", res1["arg_to_json"])

	checkSrc := `ExportAs("leaked", typeof leakedGlobal); ExportAs("proto", typeof ({}).pollutedProp); ExportAs("sym", typeof globalThis[Symbol.for("nuclei.leak")]); ExportAs("mod", typeof require("nuclei/http").tamperedProp); ExportAs("bytes", typeof bytes); ExportAs("structs", typeof structs); ExportAs("log", typeof log); ExportAs("to_json", typeof to_json); ExportAs("atob", typeof atob); ExportAs("decoded", atob("aGVsbG8=")); true;`
	checkProg := mustCompileAuto(t, checkSrc)

	assertClean := func(rt *goja.Runtime, res ExecuteResult) {
		require.NotNil(t, rt)
		require.NotSame(t, poisonRT, rt, "executed runtime must not be reused")
		for key, want := range map[string]string{
			"leaked": "undefined", "proto": "undefined", "sym": "undefined", "mod": "undefined",
			"bytes": "object", "structs": "object", "log": "function",
			"to_json": "function", "atob": "function", "decoded": "hello",
		} {
			require.Equal(t, want, res[key], "unexpected value for %s", key)
		}
	}

	var seqRT *goja.Runtime
	seqRes, err := c.ExecuteWithOptions(t.Context(), checkProg, NewExecuteArgs(), execOpts(checkSrc, func(rt *goja.Runtime) error {
		seqRT = rt
		return nil
	}))
	require.NoError(t, err)
	assertClean(seqRT, seqRes)

	const concurrency = 8
	type checkOutcome struct {
		rt  *goja.Runtime
		res ExecuteResult
		err error
	}
	outcomes := make([]checkOutcome, concurrency)
	var wg sync.WaitGroup
	for i := range concurrency {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var rt *goja.Runtime
			res, runErr := c.ExecuteWithOptions(t.Context(), checkProg, NewExecuteArgs(), execOpts(checkSrc, func(got *goja.Runtime) error {
				rt = got
				return nil
			}))
			outcomes[idx] = checkOutcome{rt: rt, res: res, err: runErr}
		}(i)
	}
	wg.Wait()

	for _, out := range outcomes {
		require.NoError(t, out.err)
		assertClean(out.rt, out.res)
	}
	require.Equal(t, int64(2+concurrency), created.Load(), "each pooled execution must create a fresh runtime")
}

// TestPooledExecutionReleasesSlotsAcrossRuns verifies that discarding executed
// runtimes still releases pooljsc concurrency slots across sequential runs.
func TestPooledExecutionReleasesSlotsAcrossRuns(t *testing.T) {
	lazySgInit()
	oldConcurrency := GetPoolingJsVmConcurrency()
	cleanupCtx := context.WithoutCancel(t.Context())
	t.Cleanup(func() {
		SetPoolingJsVmConcurrency(oldConcurrency)
		sgResizeCheck(cleanupCtx)
	})
	SetPoolingJsVmConcurrency(2)
	sgResizeCheck(t.Context())

	require.Eventually(t, func() bool {
		return pooljsc.Current() == 0
	}, 2*time.Second, 10*time.Millisecond, "pooljsc slots should drain before test runs")
	src := `ExportAs("ok", "yes"); true;`
	prog := mustCompileAuto(t, src)

	c := New()
	for range 6 {
		s := src
		res, runErr := c.ExecuteWithOptions(t.Context(), prog, NewExecuteArgs(), &ExecuteOptions{
			Source:          &s,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 2 * time.Second},
		})
		require.NoError(t, runErr)
		require.Equal(t, "yes", res["ok"])
	}
	require.Zero(t, pooljsc.Current())
}
