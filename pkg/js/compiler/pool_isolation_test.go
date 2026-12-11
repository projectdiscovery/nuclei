package compiler

import (
	"context"
	"runtime/debug"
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
	// A clean runtime comes back to the pool, and a later execution should get
	// that one instead of building a new one. Ask for it here, on one goroutine
	// running executions back to back: counting creations across the eight
	// goroutines above measured the scheduler rather than the pool. They all start
	// at once from an empty pool, and an entry in another processor's private slot
	// of a sync.Pool is not visible to them, so a loaded runner legitimately builds
	// one runtime per goroutine. The collector is held off so the pool cannot drop
	// what it holds in the middle of the check.
	previousGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(previousGC)

	reused := created.Load()
	for range concurrency {
		var rt *goja.Runtime
		res, err := c.ExecuteWithOptions(t.Context(), checkProg, NewExecuteArgs(), execOpts(checkSrc, func(got *goja.Runtime) error {
			rt = got
			return nil
		}))
		require.NoError(t, err)
		assertClean(rt, res)
	}
	require.Less(t, created.Load()-reused, int64(concurrency), "clean pooled runtimes should be reused")
}

func TestPooledExecutionDiscardsIrreversiblyMutatedRuntime(t *testing.T) {
	previousPool := gojapool
	gojapool = &sync.Pool{
		New: func() any {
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

	for _, tc := range []struct {
		name string
		src  string
	}{
		{
			name: "non-configurable global",
			src:  `Object.defineProperty(globalThis, "stuck", { value: "secret", configurable: false }); ExportAs("ok", "1"); true;`,
		},
		{
			name: "non-extensible globalThis",
			src:  `Object.preventExtensions(globalThis); ExportAs("ok", "1"); true;`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var badRT *goja.Runtime
			_, err := c.ExecuteWithOptions(t.Context(), mustCompileAuto(t, tc.src), NewExecuteArgs(), execOpts(tc.src, func(rt *goja.Runtime) error {
				badRT = rt
				return nil
			}))
			require.NoError(t, err)
			require.NotNil(t, badRT)

			checkSrc := `ExportAs("stuck", typeof stuck); ExportAs("ext", String(Object.isExtensible(globalThis))); true;`
			var nextRT *goja.Runtime
			res, err := c.ExecuteWithOptions(t.Context(), mustCompileAuto(t, checkSrc), NewExecuteArgs(), execOpts(checkSrc, func(rt *goja.Runtime) error {
				nextRT = rt
				return nil
			}))
			require.NoError(t, err)
			require.NotSame(t, badRT, nextRT, "irreversibly mutated runtime must be discarded")
			require.Equal(t, "undefined", res["stuck"])
			require.Equal(t, "true", res["ext"])
		})
	}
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
