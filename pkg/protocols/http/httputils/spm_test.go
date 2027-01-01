package httputils

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCancelStopsResultReceiver(t *testing.T) {
	constructors := map[string]func(context.Context) *StopAtFirstMatchHandler[int]{
		"blocking": func(ctx context.Context) *StopAtFirstMatchHandler[int] {
			return NewBlockingSPMHandler[int](ctx, 1, 1, true)
		},
		"nonblocking": func(ctx context.Context) *StopAtFirstMatchHandler[int] {
			return NewNonBlockingSPMHandler[int](ctx, 1, true)
		},
	}

	for name, construct := range constructors {
		t.Run(name, func(t *testing.T) {
			parent, cancelParent := context.WithCancel(context.Background())
			defer cancelParent()
			handler := construct(parent)
			done := make(chan struct{})
			go func() {
				handler.internalWg.Wait()
				close(done)
			}()

			handler.Cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("result receiver remained alive after cancellation")
			}
		})
	}
}

func TestCancelPreservesQueuedResults(t *testing.T) {
	constructors := map[string]func() *StopAtFirstMatchHandler[int]{
		"blocking": func() *StopAtFirstMatchHandler[int] {
			return NewBlockingSPMHandler[int](context.Background(), 1, 2, false)
		},
		"nonblocking": func() *StopAtFirstMatchHandler[int] {
			return NewNonBlockingSPMHandler[int](context.Background(), 2, false)
		},
	}

	for name, construct := range constructors {
		t.Run(name, func(t *testing.T) {
			for range 25 {
				handler := construct()
				entered := make(chan struct{})
				release := make(chan struct{})
				handler.SetOnResultCallback(func(value int) {
					if value == 1 {
						close(entered)
						<-release
					}
				})
				handler.ResultChan <- 1
				<-entered
				handler.ResultChan <- 2
				handler.Cancel()
				close(release)
				handler.Wait()

				found := make(map[int]bool)
				for _, result := range handler.CombinedResults() {
					found[result] = true
				}
				if !found[1] || !found[2] {
					t.Fatalf("queued results lost after cancellation: %v", found)
				}
			}
		})
	}
}

func TestAcquireHonoursCancelledContextWhenPoolIsFull(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	handler := NewBlockingSPMHandler[error](ctx, 1, 1, false)
	defer handler.Cancel()

	require.NoError(t, handler.Acquire())

	done := make(chan error, 1)
	go func() {
		done <- handler.Acquire()
	}()

	select {
	case err := <-done:
		t.Fatal("Acquire returned while the pool is full", err)
	case <-time.After(50 * time.Millisecond):
	}

	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Acquire stayed blocked after cancel")
	}
}

func TestFoundFirstMatchDistinguishesTriggerFromCancel(t *testing.T) {
	constructors := map[string]func(context.Context, bool) *StopAtFirstMatchHandler[int]{
		"blocking": func(ctx context.Context, spm bool) *StopAtFirstMatchHandler[int] {
			return NewBlockingSPMHandler[int](ctx, 1, 1, spm)
		},
		"nonblocking": func(ctx context.Context, spm bool) *StopAtFirstMatchHandler[int] {
			return NewNonBlockingSPMHandler[int](ctx, 1, spm)
		},
	}

	for name, construct := range constructors {
		t.Run(name+"/cancel", func(t *testing.T) {
			handler := construct(context.Background(), true)
			defer handler.Cancel()

			require.False(t, handler.FoundFirstMatch())
			handler.Cancel()
			require.True(t, handler.Cancelled())
			require.False(t, handler.FoundFirstMatch())
		})

		t.Run(name+"/parent_cancel", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			handler := construct(ctx, true)
			defer handler.Cancel()

			cancel()
			require.True(t, handler.Cancelled())
			require.False(t, handler.FoundFirstMatch())
		})

		t.Run(name+"/trigger", func(t *testing.T) {
			handler := construct(context.Background(), true)
			defer handler.Cancel()

			handler.Trigger()
			require.True(t, handler.Cancelled())
			require.True(t, handler.FoundFirstMatch())

			handler.Cancel()
			require.True(t, handler.FoundFirstMatch())
		})

		t.Run(name+"/disabled", func(t *testing.T) {
			handler := construct(context.Background(), false)
			defer handler.Cancel()

			handler.Trigger()
			require.False(t, handler.Cancelled())
			require.False(t, handler.FoundFirstMatch())
		})
	}
}
