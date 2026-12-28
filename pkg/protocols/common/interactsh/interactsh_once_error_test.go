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

	// the cause the client kept is what every caller has to be told
	cause := client.initErr
	require.Error(t, cause)
	require.NotEqual(t, ErrInteractshClientNotInitialized.Error(), cause.Error(),
		"the kept error is the initialization failure, not the bare sentinel")

	for urlErr := range errs {
		require.Error(t, urlErr)
		require.NotEqual(t, ErrInteractshClientNotInitialized.Error(), urlErr.Error(),
			"every caller has to be told why the client could not be created, not just the one that ran the initialization")
		require.Contains(t, urlErr.Error(), "127.0.0.1:1",
			"the caller is told the address the initialization failed on, not just the sentinel")
	}
}

// TestURLKeepsTheSentinelWhenInteractshIsDisabled covers the one case where the
// kept error is the sentinel itself: with interactsh switched off there is no
// initialization to fail, so a caller is told the sentinel unchanged, as it was
// before the cause was kept on the client.
func TestURLKeepsTheSentinelWhenInteractshIsDisabled(t *testing.T) {
	client, err := New(&Options{NoInteractsh: true})
	require.NoError(t, err)

	for i := 0; i < 3; i++ {
		_, urlErr := client.URL()
		require.Equal(t, ErrInteractshClientNotInitialized.Error(), urlErr.Error(),
			"call %d reports the sentinel itself", i+1)
	}
}
