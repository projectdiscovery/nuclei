package dnsclientpool

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

// A configuration that does not set a retry count still sends its query once:
// the zero value must not turn the client into one that never queries.
func TestDohClientQueriesWithoutExplicitRetries(t *testing.T) {
	var hits atomic.Int32
	server := newDohServer(t, &hits)
	options := dohOptions(t, nil)

	client, err := Get(options, &Configuration{Resolvers: []string{"doh:" + server.URL + "/dns-query:get"}})
	require.NoError(t, err)

	response, err := client.Do(txtQuery())
	require.NoError(t, err, "a client without an explicit retry count never queried")
	require.NotNil(t, response)
	require.Equal(t, int32(1), hits.Load())
}

// When every attempt fails, the error has to keep the resolver's own error:
// "retries exceeded" alone hides whether the resolver refused the connection
// or the proxy was down, and retryabledns keeps it for the same reason.
func TestDohClientKeepsTheResolverError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	options := dohOptions(t, nil)
	client, err := Get(options, &Configuration{Retries: 1, Resolvers: []string{"doh:http://" + address + "/dns-query:post"}})
	require.NoError(t, err)

	_, err = client.Do(txtQuery())
	require.ErrorIs(t, err, retryabledns.ErrRetriesExceeded)
	require.Contains(t, err.Error(), "refused", "the pool dropped the resolver error")
}
