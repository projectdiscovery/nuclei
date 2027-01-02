package dnsclientpool

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// isolatePool gives a test its own client pool and normal client, so a second
// run in the same process (go test -count=2) builds its client fresh instead of
// reusing the cached one, whose resolver counter has already advanced.
func isolatePool(t *testing.T) {
	t.Helper()

	previousClient := normalClient
	previousPool := clientPool
	t.Cleanup(func() {
		normalClient = previousClient
		clientPool = previousPool
	})
	normalClient = nil
	clientPool = nil
}

// A plain resolver list has to start at the first entry, like the DoH and DoT
// path, instead of delegating to retryabledns's shifted first attempt.
func TestPlainResolverListStartsWithTheFirstResolver(t *testing.T) {
	isolatePool(t)

	options := &types.Options{}
	require.NoError(t, Init(options))

	client, err := Get(options, &Configuration{Retries: 1, Resolvers: []string{
		"127.0.0.1:1",
		"127.0.0.1:2",
	}})
	require.NoError(t, err)

	_, err = client.Do(txtQuery())
	require.Error(t, err)
	require.Contains(t, err.Error(), "127.0.0.1:1", "the first resolver of the list was not queried")
	require.NotContains(t, err.Error(), "127.0.0.1:2", "the query went to a later resolver of the list")
}

// A plain resolver configuration with no retry count still builds and sends
// its query once instead of failing validation.
func TestPlainClientQueriesWithoutExplicitRetries(t *testing.T) {
	isolatePool(t)

	options := &types.Options{}
	require.NoError(t, Init(options))

	client, err := Get(options, &Configuration{Resolvers: []string{"127.0.0.1:1"}})
	require.NoError(t, err, "a plain client without an explicit retry count failed to build")

	_, err = client.Do(txtQuery())
	require.Error(t, err)
	require.Contains(t, err.Error(), "127.0.0.1:1")
}
