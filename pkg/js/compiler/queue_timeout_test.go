package compiler

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	syncutil "github.com/projectdiscovery/utils/sync"
	"github.com/stretchr/testify/require"
)

// The queue-budget test proves that time spent waiting for admission is not
// charged to the script's own budget. Admission itself is bounded by that
// budget, so the three numbers have to satisfy a relation rather than sit close
// together: the queue wait and the script's own work are each well inside the
// budget, while together they are well past it. A defect that charges queue
// time to the execution therefore fails by the margin by which they exceed it,
// and a loaded runner can add hundreds of milliseconds without turning the test
// red. The script's work is wall-clock bound, so the race detector does not
// stretch it and one set of numbers serves every build.
const (
	quickScriptWork   = 1200 * time.Millisecond
	quickQueueRelease = 1200 * time.Millisecond
	quickScriptBudget = 2 * time.Second

	// The queue wait only catches a regression if the wait plus the script's own
	// work overruns the budget by a real margin; that overrun is what the defect
	// has to spend, so it is asserted rather than assumed.
	quickQueueOverrun = quickQueueRelease + quickScriptWork - quickScriptBudget
)

// These tests replace global admission pools and must not run in parallel.
// Go suspends parallel package tests until these sequential tests finish.
func TestExecutionTimeoutAfterAdmission(t *testing.T) {
	lazySgInit()
	lazyFixedSgInit()
	oldPool, oldEphemeral := pooljsc, ephemeraljsc
	oldConcurrency := PoolingJsVmConcurrency
	t.Cleanup(func() {
		pooljsc, ephemeraljsc = oldPool, oldEphemeral
		PoolingJsVmConcurrency = oldConcurrency
	})
	PoolingJsVmConcurrency = 1

	for _, pooled := range []bool{true, false} {
		name := "non-pooled"
		if pooled {
			name = "pooled"
		}
		t.Run(name, func(t *testing.T) {
			pool, err := syncutil.New(syncutil.WithSize(1))
			require.NoError(t, err)
			if pooled {
				pooljsc = pool
			} else {
				ephemeraljsc = pool
			}

			execute := func(ctx context.Context, source string, budget time.Duration, callback func(*goja.Runtime) error) (ExecuteResult, error) {
				program, err := SourceAutoMode(source, false)
				require.NoError(t, err)
				return New().ExecuteWithOptions(ctx, program, nil, &ExecuteOptions{
					Source: &source, Callback: callback,
					TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: budget},
				})
			}
			// The script's own work is wall-clock bound, so the race detector does
			// not stretch it; the budget leaves it an order of magnitude of room.
			quick := fmt.Sprintf(`var until = Date.now() + %d; while (Date.now() < until) {} "matched-evidence";`, quickScriptWork.Milliseconds())
			loop := `while (true) {}`
			if pooled {
				quick = fmt.Sprintf(`var until = Date.now() + %d; while (Date.now() < until) {} ExportAs("proof", "matched-evidence"); Export(true);`, quickScriptWork.Milliseconds())
				loop = `Export(true); while (true) {}`
			}

			if pooled {
				t.Run("admission-budget-includes-resize", func(t *testing.T) {
					occupied, err := syncutil.New(syncutil.WithSize(2))
					require.NoError(t, err)
					occupied.Add()
					occupied.Add()
					pooljsc = occupied
					defer func() {
						occupied.Done()
						occupied.Done()
						pooljsc = pool
					}()
					ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
					defer cancel()
					started := false
					begin := time.Now()
					_, err = execute(ctx, quick, 50*time.Millisecond, func(*goja.Runtime) error {
						started = true
						return nil
					})
					require.ErrorIs(t, err, context.DeadlineExceeded)
					require.False(t, started)
					require.Less(t, time.Since(begin), 250*time.Millisecond)
				})
			}

			t.Run("quick-script-after-queue", func(t *testing.T) {
				// The same script succeeds without contention.
				result, err := execute(t.Context(), quick, quickScriptBudget, nil)
				require.NoError(t, err)
				require.True(t, result.GetSuccess())

				pool.Add()
				released := make(chan struct{})
				var releaseOnce sync.Once
				release := func() {
					releaseOnce.Do(func() {
						pool.Done()
						close(released)
					})
				}
				// Release only once the request is waiting for the slot. A timer
				// started before the call would let compilation eat into the wait,
				// and a regression charging queue time to the budget would then pass
				// on a slow enough runner.
				queued := make(chan time.Time, 1)
				go func() {
					deadline := time.Now().Add(10 * time.Second)
					for pool.Current() < 2 && time.Now().Before(deadline) {
						time.Sleep(time.Millisecond)
					}
					queued <- time.Now()
					time.Sleep(quickQueueRelease)
					release()
				}()
				defer release()
				started := false
				var startedAt time.Time
				begin := time.Now()
				result, err = execute(t.Context(), quick, quickScriptBudget, func(*goja.Runtime) error {
					started = true
					startedAt = time.Now()
					return nil
				})
				t.Logf("queue release=%s, JS budget=%s, elapsed=%s, started=%v, result=%v, error=%v", quickQueueRelease, quickScriptBudget, time.Since(begin), started, result, err)
				require.NoError(t, err)
				require.True(t, started)
				require.True(t, result.GetSuccess())
				waited := startedAt.Sub(<-queued)
				require.GreaterOrEqual(t, waited, quickQueueRelease, "the request must have waited out the queue release before it started")
				require.Greater(t, quickQueueOverrun, 250*time.Millisecond, "the queue wait must overrun the script budget by a real margin, or charging it would not time the script out")
				if pooled {
					require.Equal(t, "matched-evidence", result["proof"])
				} else {
					require.Equal(t, "matched-evidence", result["response"])
				}
			})

			t.Run("caller-deadline-in-queue", func(t *testing.T) {
				pool.Add()
				defer pool.Done()
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				started := false
				_, err := execute(ctx, quick, time.Second, func(*goja.Runtime) error {
					started = true
					return nil
				})
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.False(t, started)
			})

			t.Run("caller-cancels-queued-execution", func(t *testing.T) {
				pool.Add()
				defer pool.Done()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				timer := time.AfterFunc(50*time.Millisecond, cancel)
				defer timer.Stop()
				started := false
				_, err := execute(ctx, quick, time.Second, func(*goja.Runtime) error {
					started = true
					return nil
				})
				require.ErrorIs(t, err, context.Canceled)
				require.False(t, started)
			})

			t.Run("admission-budget", func(t *testing.T) {
				pool.Add()
				defer pool.Done()
				started := false
				_, err := execute(t.Context(), quick, 50*time.Millisecond, func(*goja.Runtime) error {
					started = true
					return nil
				})
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.False(t, started)
			})

			t.Run("caller-deadline-during-execution", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				started := false
				_, err := execute(ctx, loop, time.Second, func(*goja.Runtime) error {
					started = true
					return nil
				})
				require.True(t, started)
				require.ErrorIs(t, err, context.DeadlineExceeded)
			})

			t.Run("nonpositive-budget", func(t *testing.T) {
				for _, budget := range []time.Duration{0, -time.Millisecond} {
					_, err := execute(t.Context(), quick, budget, nil)
					require.ErrorIs(t, err, context.DeadlineExceeded)
				}
			})

			t.Run("execution-budget", func(t *testing.T) {
				_, err := execute(t.Context(), loop, 50*time.Millisecond, nil)
				require.ErrorIs(t, err, context.DeadlineExceeded)
			})
		})
	}
}

func TestExecuteProgramWithoutTimeoutVariants(t *testing.T) {
	for _, source := range []string{`true;`, `Export(true);`} {
		program, err := SourceAutoMode(source, false)
		require.NoError(t, err)
		value, err := ExecuteProgram(t.Context(), program, NewExecuteArgs(), &ExecuteOptions{Source: &source})
		require.NoError(t, err)
		require.True(t, value.ToBoolean())
	}
}

// without timeouts the execution context still ends with the script, so the
// sockets and listeners that close on it do not outlive the run
func TestExecutionContextEndsWithoutTimeouts(t *testing.T) {
	for _, opts := range []*ExecuteOptions{nil, {}} {
		parent, cancelParent := context.WithCancel(context.Background())
		ctx, cancel := executionTimeout(parent, opts)
		require.NoError(t, ctx.Err())
		closed := make(chan struct{})
		context.AfterFunc(ctx, func() { close(closed) })

		cancel()
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("the execution context was not cancelled by its cancel func")
		}
		require.NoError(t, parent.Err(), "the caller's context must stay alive")
		cancelParent()
	}
}
