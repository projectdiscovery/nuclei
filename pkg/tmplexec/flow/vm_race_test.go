package flow

import (
	"context"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// resetJSPoolForTest re-arms the process-global pool so a test observes the
// first-call sizing path again.
func resetJSPoolForTest(t *testing.T) {
	t.Helper()
	old := sizedgojapool
	jsOnce = sync.Once{}
	sizedgojapool = nil
	t.Cleanup(func() {
		jsOnce = sync.Once{}
		sizedgojapool = old
	})
}

// TestGetJSRuntimeDoesNotMutateOptions pins that pool sizing never writes
// back to the caller's options. The previous code assigned
// opts.JsConcurrency = 100 inside jsOnce.Do: a silent mutation of a struct
// the caller may reuse for another engine, and a data race with any
// concurrent reader of that field.
func TestGetJSRuntimeDoesNotMutateOptions(t *testing.T) {
	resetJSPoolForTest(t)
	opts := &types.Options{}
	runtime, err := GetJSRuntimeContext(context.Background(), opts)
	require.NoError(t, err)
	require.NotNil(t, runtime)
	PutJSRuntime(runtime, true)
	require.Zero(t, opts.JsConcurrency)
}

// TestGetJSRuntimeContextConcurrentOptionsRead fails under -race if the
// first-call sizing path writes to the shared options while another
// goroutine reads it.
func TestGetJSRuntimeContextConcurrentOptionsRead(t *testing.T) {
	resetJSPoolForTest(t)
	opts := &types.Options{}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		runtime, err := GetJSRuntimeContext(context.Background(), opts)
		if err == nil {
			PutJSRuntime(runtime, true)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = opts.JsConcurrency
		}
	}()
	wg.Wait()
}
