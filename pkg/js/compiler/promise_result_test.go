package compiler

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// A rejected promise is the script's error, not a value. Before this fix the
// execution reported success with the promise object itself as the response, so
// a template matching on success reported a finding for a call that failed.
func TestRejectedPromiseIsAnError(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{"error-object", `Promise.reject(new Error("boom"))`, "boom"},
		{"string-reason", `Promise.reject("boom")`, "boom"},
		{"async-throw", `async function f(){ throw new Error("boom") } f()`, "boom"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := executeScript(t, t.Name(), false, tc.script)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.Equal(t, err.Error(), result["error"])
		})
	}
}

// A promise that never settles has produced no result. Reporting it beats
// handing the template a pending promise it reads as a successful response.
func TestUnsettledPromiseIsAnError(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `new Promise(function(){})`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "never settled")
	require.Equal(t, err.Error(), result["error"])
}

// A fulfilled promise contributes the value it was fulfilled with, so a script
// that ends on an async call keeps returning its data.
func TestFulfilledPromiseIsUnwrapped(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `Promise.resolve(42)`)
	require.NoError(t, err)
	require.EqualValues(t, 42, result["response"])
	require.Equal(t, true, result["success"])
}

// A script that uses Export or ExportAs runs wrapped in an IIFE on the pooled
// runtime. Its rejected promise is as much an error as one returned directly,
// whether the script returns it or leaves it unhandled.
func TestRejectedPromiseIsAnErrorInPooledScript(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{"export-unhandled", `Export("ok"); Promise.reject(new Error("boom"))`, "boom"},
		{"export-returned", `Export("ok"); return Promise.reject(new Error("boom"))`, "boom"},
		{"export-as-unhandled", `ExportAs("ok", "1"); Promise.reject(new Error("boom"))`, "boom"},
		{"export-async", `Export("ok"); async function f(){ throw new Error("boom") } f()`, "boom"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := executeScript(t, t.Name(), false, tc.script)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.Equal(t, err.Error(), result["error"])
			require.False(t, result.GetSuccess())
		})
	}
}

// A fulfilled promise from a pooled script contributes its value to the
// exported response like any other script result.
func TestFulfilledPromiseInPooledScriptIsUnwrapped(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `Export("ok"); return Promise.resolve(42)`)
	require.NoError(t, err)
	require.Equal(t, "ok42", result["response"])
	require.Equal(t, true, result["success"])
}

// A rejection the script handled is not an error.
func TestHandledPromiseRejectionIsNotAnError(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `Export("ok"); Promise.reject("boom").catch(function(){});`)
	require.NoError(t, err)
	require.Equal(t, "ok", result["response"])
	require.Equal(t, true, result["success"])
}

// Converting a rejection reason to a string runs user code, which must not
// panic the scan or escape the runtime.
func TestRejectedPromiseReasonConversionDoesNotPanic(t *testing.T) {
	tests := []struct {
		name   string
		script string
	}{
		{"no-prototype", `Promise.reject(Object.create(null))`},
		{"throwing-toString", `Promise.reject({toString(){ throw new Error("x") }})`},
		{"throwing-toString-object", `var o = {}; o.toString = function(){ throw o }; Promise.reject(o)`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := executeScript(t, t.Name(), false, tc.script)
			require.Error(t, err)
			require.Contains(t, err.Error(), "script returned a rejected promise")
			require.NotContains(t, err.Error(), "panic:")
			require.Equal(t, err.Error(), result["error"])
		})
	}
}

// Converting the reason runs user code under the execution timeout, not after
// the session has returned.
func TestRejectedPromiseReasonConversionRespectsTimeout(t *testing.T) {
	script := `Promise.reject({toString(){ while(true){} }})`
	compiled, err := SourceAutoMode(script, false)
	require.NoError(t, err)
	started := time.Now()
	result, err := New().ExecuteWithOptions(t.Context(), compiled, NewExecuteArgs(), &ExecuteOptions{
		ExecutionId: t.Name(),
		Source:      &script,
		TimeoutVariants: &types.Timeouts{
			JsCompilerExecutionTimeout: 300 * time.Millisecond,
		},
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, err.Error(), result["error"])
	require.Less(t, time.Since(started), 5*time.Second)
}

// Empty rejection reasons and empty fulfillment values keep their boundary
// behaviour: no reason given is still an error, and undefined or null resolve
// to a non-successful response without one.
func TestPromiseBoundaryValues(t *testing.T) {
	for _, script := range []string{`Promise.reject()`, `Promise.reject(null)`, `Promise.reject(undefined)`} {
		result, err := executeScript(t, "reject-boundary", false, script)
		require.Error(t, err)
		require.Contains(t, err.Error(), "no reason given")
		require.Equal(t, err.Error(), result["error"])
	}
	for _, script := range []string{`Promise.resolve()`, `Promise.resolve(undefined)`, `Promise.resolve(null)`} {
		result, err := executeScript(t, "resolve-boundary", false, script)
		require.NoError(t, err)
		require.Nil(t, result["response"])
		require.Equal(t, false, result["success"])
	}
}

// Checking whether a result is a promise must not export it a second time,
// because exporting an object evaluates its getters.
func TestNonPromiseResultIsExportedOnce(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `({n:0, get v(){ return ++this.n; }})`)
	require.NoError(t, err)
	exported, ok := result["response"].(map[string]interface{})
	require.True(t, ok)
	require.EqualValues(t, 0, exported["n"])
	require.EqualValues(t, 1, exported["v"])
}

// The pooled finalizer must also export the returned object only once before
// stringifying it.
func TestPooledResultIsExportedOnce(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `Export("ok"); return ({n:0, get v(){ return ++this.n; }})`)
	require.NoError(t, err)
	require.Equal(t, "okmap[n:0 v:1]", result["response"])
}

// A rejection that gets a handler must not stay retained by the session for
// the rest of the script run.
func TestHandledRejectionIsReleased(t *testing.T) {
	runtime := goja.New()
	value, err := runtime.RunString(`new Promise(function(resolve, reject){ reject("boom") })`)
	require.NoError(t, err)
	promise, ok := value.Export().(*goja.Promise)
	require.True(t, ok)
	s := &session{}
	s.trackPromiseRejection(promise, goja.PromiseRejectionReject)
	require.Len(t, s.unhandledOrder, 1)
	s.trackPromiseRejection(promise, goja.PromiseRejectionHandle)
	require.Empty(t, s.unhandledOrder)
	_, retained := s.unhandledRejections[promise]
	require.False(t, retained)
}

// A thrown error and a plain object result keep their existing behaviour.
func TestThrownErrorIsUnchanged(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `throw new Error("boom")`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "boom")
	require.Equal(t, err.Error(), result["error"])
}

func TestNonPromiseResultIsUnchanged(t *testing.T) {
	result, err := executeScript(t, t.Name(), false, `({value: "kept"})`)
	require.NoError(t, err)
	require.Equal(t, true, result["success"])
	require.Equal(t, map[string]interface{}{"value": "kept"}, result["response"])
}
