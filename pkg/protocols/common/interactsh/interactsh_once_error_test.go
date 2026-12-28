package interactsh

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestURLReportsTheInitializationErrorToEveryCaller covers the sync.Once around
// the client initialization. Only the goroutine that runs the initialization gets
// its error; a caller that waited for it found no client and got the bare
// sentinel, which says nothing about why the client could not be created. A scan
// that starts several templates at once then reports a cause for one of them and
// nothing for the rest.
func TestURLReportsTheInitializationErrorToEveryCaller(t *testing.T) {
	// port 1 on the loopback is closed: creating the client fails to connect
	client, err := New(&Options{ServerURL: "http://127.0.0.1:1"})
	require.NoError(t, err)

	const callers = 8
	start := make(chan struct{})
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, urlErr := client.URL()
			errs <- urlErr
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	for urlErr := range errs {
		require.Error(t, urlErr)
		require.NotEqual(t, ErrInteractshClientNotInitialized.Error(), urlErr.Error(),
			"every caller has to be told why the client could not be created, not just the one that ran the initialization")
	}
}
