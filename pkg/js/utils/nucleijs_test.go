package utils

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

func TestNucleiJSContextFallback(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		ctx := (*NucleiJS)(nil).Context()
		require.NotNil(t, ctx)
		require.NoError(t, ctx.Err())
	})

	t.Run("missing runtime context", func(t *testing.T) {
		ctx := NewNucleiJS(goja.New()).Context()
		require.NotNil(t, ctx)
		require.NoError(t, ctx.Err())
	})
}

func TestNucleiJSContextUsesRuntimeValue(t *testing.T) {
	runtime := goja.New()
	expected, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	runtime.SetContextValue("ctx", expected)

	ctx := NewNucleiJS(runtime).Context()
	require.Same(t, expected, ctx)

	deadline, ok := ctx.Deadline()
	require.True(t, ok)
	expectedDeadline, _ := expected.Deadline()
	require.Equal(t, expectedDeadline, deadline)
}

func TestNucleiJSExecutionId(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		execId := (*NucleiJS)(nil).ExecutionId()
		require.Empty(t, execId)
	})

	t.Run("nil vm", func(t *testing.T) {
		execId := (&NucleiJS{}).ExecutionId()
		require.Empty(t, execId)
	})

	t.Run("missing context value", func(t *testing.T) {
		execId := NewNucleiJS(goja.New()).ExecutionId()
		require.Empty(t, execId)
	})

	t.Run("non-string context value", func(t *testing.T) {
		runtime := goja.New()
		runtime.SetContextValue("executionId", 12345)
		execId := NewNucleiJS(runtime).ExecutionId()
		require.Empty(t, execId)
	})

	t.Run("valid context value", func(t *testing.T) {
		runtime := goja.New()
		runtime.SetContextValue("executionId", "test-id-123")
		execId := NewNucleiJS(runtime).ExecutionId()
		require.Equal(t, "test-id-123", execId)
	})
}

func TestNucleiJSThrowWithNilVM(t *testing.T) {
	t.Run("nil receiver panic is goja value", func(t *testing.T) {
		defer func() {
			r := recover()
			require.NotNil(t, r)
			_, ok := r.(goja.Value)
			require.True(t, ok, "expected panic value to be goja.Value")
		}()
		(*NucleiJS)(nil).Throw("test error %s", "arg")
	})

	t.Run("nil vm panic is goja value", func(t *testing.T) {
		defer func() {
			r := recover()
			require.NotNil(t, r)
			_, ok := r.(goja.Value)
			require.True(t, ok, "expected panic value to be goja.Value")
		}()
		(&NucleiJS{}).Throw("test error")
	})

	t.Run("nil receiver GetArg panic is goja value", func(t *testing.T) {
		defer func() {
			r := recover()
			require.NotNil(t, r)
			_, ok := r.(goja.Value)
			require.True(t, ok, "expected panic value to be goja.Value")
		}()
		(*NucleiJS)(nil).GetArg(nil, 0)
	})
}
