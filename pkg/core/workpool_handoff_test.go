package core

import (
	"runtime"
	"sync"
	"testing"
)

func TestConcurrentRefreshAppliesLatestLimit(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	low := WorkPoolConfig{TypeConcurrency: 1, HeadlessTypeConcurrency: 1}
	high := WorkPoolConfig{TypeConcurrency: 2, HeadlessTypeConcurrency: 2}
	pool := NewWorkPool(low)
	for i := 0; i < 20000; i++ {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, config := range []WorkPoolConfig{low, high} {
			wg.Go(func() {
				<-start
				pool.RefreshWithConfigContext(t.Context(), config)
			})
		}
		close(start)
		wg.Wait()
		if want, got := pool.config.TypeConcurrency, pool.Default.Size; want != got {
			t.Fatalf("refresh %d recorded a limit of %d, but left a running limit of %d", i, want, got)
		}
	}
}
