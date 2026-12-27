package code

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExecFuncWithOutcome(t *testing.T) {
	t.Run("returns worker result with completed true", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		val, err, completed := execFuncWithOutcome(ctx, func() (string, error) {
			return "ok", nil
		})
		require.True(t, completed)
		require.NoError(t, err)
		require.Equal(t, "ok", val)
	})

	t.Run("returns worker error with completed true", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		boom := errors.New("boom")
		val, err, completed := execFuncWithOutcome(ctx, func() (string, error) {
			return "partial", boom
		})
		require.True(t, completed)
		require.ErrorIs(t, err, boom)
		require.Equal(t, "partial", val)
	})

	t.Run("returns context error with completed false when worker blocks", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		release := make(chan struct{})
		defer close(release)

		go func() {
			<-started
			cancel()
		}()

		val, err, completed := execFuncWithOutcome(ctx, func() (string, error) {
			close(started)
			<-release
			return "late", nil
		})
		require.False(t, completed)
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, val)
	})

	t.Run("returns context error immediately when already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		called := false
		val, err, completed := execFuncWithOutcome(ctx, func() (int, error) {
			called = true
			return 42, nil
		})
		require.False(t, completed)
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, val)
		require.False(t, called)
	})
}
