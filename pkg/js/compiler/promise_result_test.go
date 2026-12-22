package compiler

import (
	"testing"

	"github.com/stretchr/testify/require"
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
