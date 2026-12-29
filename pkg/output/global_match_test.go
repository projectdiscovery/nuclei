package output

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// The interactsh poller writes InternalEvent under the event lock while the
// template callbacks look for the global matcher flag: run with -race.
func TestIsGlobalMatchConcurrentWrites(t *testing.T) {
	event := &InternalWrappedEvent{InternalEvent: InternalEvent{"global-matchers": true}}
	require.True(t, event.IsGlobalMatch())
	require.False(t, (&InternalWrappedEvent{InternalEvent: InternalEvent{}}).IsGlobalMatch())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			event.Lock()
			event.InternalEvent["interactsh_protocol"] = "dns"
			event.Unlock()
		}
	}()
	for i := 0; i < 1000; i++ {
		require.True(t, event.IsGlobalMatch())
	}
	wg.Wait()
}
