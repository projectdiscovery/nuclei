package compiler

import (
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// runOnPooledRuntime runs src the way a pooled execution does: on a global
// object of its own carrying the runtime's globals, which is dropped when it
// ends.
func runOnPooledRuntime(t *testing.T, runtime *goja.Runtime, src string) {
	t.Helper()
	require.True(t, beginPooledRun(runtime), "the runtime has no globals to run in front of")
	_, err := runtime.RunString(src)
	require.True(t, endPooledRun(runtime), "the runtime could not take its globals back")
	require.NoError(t, err)
}

// readOnPooledRuntime evaluates expr on a pooled execution of its own and
// returns what it evaluates to.
func readOnPooledRuntime(t *testing.T, runtime *goja.Runtime, expr string) string {
	t.Helper()
	require.True(t, beginPooledRun(runtime), "the runtime has no globals to run in front of")
	value, err := runtime.RunString(expr)
	require.True(t, endPooledRun(runtime), "the runtime could not take its globals back")
	require.NoError(t, err)
	return value.String()
}

// A pooled execution runs on a global object of its own carrying the runtime's
// globals. It reads the built-ins the runtime has, writes the globals it sets to
// its own object, and that object is dropped when it ends.
func TestPooledExecutionRunsOnItsOwnGlobalObject(t *testing.T) {
	previousPool := gojapool
	gojapool = &sync.Pool{
		New: func() any {
			return createNewRuntime()
		},
	}
	t.Cleanup(func() { gojapool = previousPool })

	c := New()
	run := func(src string) ExecuteResult {
		t.Helper()
		source := src
		opts := &ExecuteOptions{
			Source:          &source,
			TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
		}
		result, err := c.ExecuteWithOptions(t.Context(), mustCompileAuto(t, src), NewExecuteArgs(), opts)
		require.NoError(t, err)
		return result
	}

	// the first execution writes a global and reads the built-ins.
	first := run(`leaked = "yes"; ExportAs("json", typeof to_json); ExportAs("console", typeof console); true;`)
	require.Equal(t, "function", first["json"], "a pooled execution lost the runtime's built-ins")
	require.Equal(t, "object", first["console"], "a pooled execution lost the runtime's modules")

	// the second execution does not see the global the first one wrote, and still
	// has the built-ins.
	second := run(`ExportAs("leaked", typeof leaked); ExportAs("json", typeof to_json); true;`)
	require.Equal(t, "undefined", second["leaked"], "a global written by one execution was visible to the next")
	require.Equal(t, "function", second["json"], "the runtime's built-ins are gone after a run")
}

// The global object of an execution carries the runtime's globals behind it, so
// a script that reaches through its prototype reaches the runtime's own global
// object. That object is frozen, so the write fails instead of leaving state for
// the next execution.
func TestPooledExecutionKeepsGlobalsOffTheGlobalPrototype(t *testing.T) {
	runtime := createNewRuntime()

	runOnPooledRuntime(t, runtime, `Object.getPrototypeOf(globalThis).leaked = "secret"; true;`)
	require.Equal(t, "undefined", readOnPooledRuntime(t, runtime, `typeof leaked`),
		"a write through the prototype of globalThis reached the next execution")

	require.Equal(t, "true", readOnPooledRuntime(t, runtime, `String(Object.isFrozen(Object.getPrototypeOf(globalThis)))`),
		"the globals of the runtime are writable through the prototype of globalThis")
}

// The constructors a script reaches are shared by every execution on the
// runtime, so a rewritten static method has to stop at the execution that
// rewrote it.
func TestPooledExecutionKeepsConstructorStaticsOffTheNextRun(t *testing.T) {
	runtime := createNewRuntime()

	runOnPooledRuntime(t, runtime, `Date.now = function() { return 0; }; true;`)
	require.Equal(t, "true", readOnPooledRuntime(t, runtime, `String(Date.now() > 1000000000000)`),
		"a rewritten Date.now outlived the execution that rewrote it")

	runOnPooledRuntime(t, runtime, `Math.max = function() { return 0; }; true;`)
	require.Equal(t, "2", readOnPooledRuntime(t, runtime, `String(Math.max(1, 2))`),
		"a rewritten Math.max outlived the execution that rewrote it")
}

// globalThis of an execution is the object it runs on, and does not show up in a
// for-in over the globals, as it does not on a runtime that was just created.
func TestPooledExecutionGlobalThisIsNotEnumerable(t *testing.T) {
	runtime := createNewRuntime()

	require.Equal(t, "0", readOnPooledRuntime(t, runtime, `(function() {
		var seen = 0;
		for (var name in globalThis) {
			if (name === "globalThis") seen++;
		}
		return String(seen);
	})()`), "globalThis showed up in a for-in over the globals")

	require.Equal(t, "true", readOnPooledRuntime(t, runtime, `String(globalThis === (function() { return this; })())`),
		"globalThis of an execution is not the object the execution runs on")
}

// exports holds the helpers the native scripts registered, and an execution
// reads them through the prototype of its global object. Rewriting one of them
// there has to stop at the execution that rewrote it.
func TestPooledExecutionKeepsExportsOffTheNextRun(t *testing.T) {
	runtime := createNewRuntime()

	runOnPooledRuntime(t, runtime, `exports.to_json = function() { return "secret"; }; true;`)
	require.Equal(t, "true", readOnPooledRuntime(t, runtime, `String(exports.to_json({a: 1}) !== "secret")`),
		"a rewritten export outlived the execution that rewrote it")
}

// The registry the runtime was created with caches modules, and an execution
// used to reach it through the prototype of its global object. It is not there
// any more: each execution installs a registry of its own.
func TestPooledExecutionKeepsTheRuntimeRegistryOffTheNextRun(t *testing.T) {
	runtime := createNewRuntime()

	runOnPooledRuntime(t, runtime, `var base = Object.getPrototypeOf(globalThis);
		if (base && base.require) { base.require("nuclei/http").leaked = "secret"; }
		true;`)
	require.Equal(t, "undefined", readOnPooledRuntime(t, runtime, `(function() {
		var base = Object.getPrototypeOf(globalThis);
		if (!base || !base.require) return "undefined";
		return typeof base.require("nuclei/http").leaked;
	})()`), "a module mutated through the runtime's own registry reached the next execution")
}

// A program without an export token runs on a runtime built for it, which keeps
// an ordinary global object: assigning to the name of a built-in global shadows
// it for that execution.
func TestNonPooledExecutionShadowsBuiltinGlobals(t *testing.T) {
	src := `to_json = function() { return "custom"; }; to_json({});`
	program, err := SourceAutoMode(src, false)
	require.NoError(t, err)
	value, err := ExecuteProgram(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{Source: &src})
	require.NoError(t, err)
	require.Equal(t, "custom", value.String(), "the non-pooled path no longer shadows a built-in global")
}

// Freezing a constructor does not freeze the functions it holds, and a script
// can reach those too.
func TestPooledExecutionKeepsMethodObjectsOffTheNextRun(t *testing.T) {
	runtime := createNewRuntime()

	runOnPooledRuntime(t, runtime, `Date.now.leaked = "secret"; true;`)
	require.Equal(t, "undefined", readOnPooledRuntime(t, runtime, `typeof Date.now.leaked`),
		"a property added to a shared method outlived the execution that added it")

	runOnPooledRuntime(t, runtime, `JSON.stringify.leaked = "secret"; true;`)
	require.Equal(t, "undefined", readOnPooledRuntime(t, runtime, `typeof JSON.stringify.leaked`),
		"a property added to a shared method outlived the execution that added it")
}

// An accessor is a function of its own, and a symbol key is not returned by
// getOwnPropertyNames, so a property left on either used to outlive the
// execution that set it.
func TestPooledExecutionKeepsAccessorAndSymbolPropertiesOffTheNextRun(t *testing.T) {
	runtime := createNewRuntime()

	runOnPooledRuntime(t, runtime, `Object.getOwnPropertyDescriptor(Map.prototype, "size").get.leaked = "secret"; Array.prototype[Symbol.unscopables].leaked = "secret"; true;`)
	require.Equal(t, "undefined", readOnPooledRuntime(t, runtime, `typeof Object.getOwnPropertyDescriptor(Map.prototype, "size").get.leaked`),
		"a property on an accessor function outlived the execution that set it")
	require.Equal(t, "undefined", readOnPooledRuntime(t, runtime, `typeof Array.prototype[Symbol.unscopables].leaked`),
		"a property under a symbol key outlived the execution that set it")
}

// Prototypes shared through a prototype chain or created lazily on first use
// are reachable from a pooled execution too, so writes to them have to stop at
// the execution that made them.
func TestPooledExecutionKeepsSharedPrototypesOffTheNextRun(t *testing.T) {
	cases := map[string]string{
		"typed array":        `Object.getPrototypeOf(Uint8Array.prototype)`,
		"array iterator":     `Object.getPrototypeOf([][Symbol.iterator]())`,
		"map iterator":       `Object.getPrototypeOf((new Map()).entries())`,
		"set iterator":       `Object.getPrototypeOf((new Set()).values())`,
		"string iterator":    `Object.getPrototypeOf(""[Symbol.iterator]())`,
		"regexp matchAll":    `Object.getPrototypeOf("".matchAll(/x/g))`,
		"iterator helper":    `Object.getPrototypeOf([].values().map(function(x) { return x; }))`,
		"wrapped iterator":   `Object.getPrototypeOf(Iterator.from({ next: function() { return { done: true }; } }))`,
		"iterator prototype": `Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]()))`,
		"async function":     `Object.getPrototypeOf(async function() {})`,
		"generator function": `Object.getPrototypeOf(function*() {})`,
		"generator instance": `Object.getPrototypeOf((function*() {}).prototype)`,
	}
	for name, proto := range cases {
		t.Run(name, func(t *testing.T) {
			runtime := createNewRuntime()
			runOnPooledRuntime(t, runtime, proto+`.leaked = "secret"; true;`)
			require.Equal(t, "undefined", readOnPooledRuntime(t, runtime, `typeof `+proto+`.leaked`),
				"a write to a shared prototype reached the next execution")
		})
	}
}
