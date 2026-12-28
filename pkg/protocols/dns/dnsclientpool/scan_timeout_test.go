package dnsclientpool

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

// A scan that sets no -timeout still reaches the client with a positive value:
// the flag defaults to 10s and the SDK to 5s. Neither may lengthen the wait past
// the client default that every query had before the scan timeout was carried
// here. Only a shorter -timeout changes the wait.
func TestScanTimeoutKeepsTheClientDefault(t *testing.T) {
	require.Equal(t, 3*time.Second, retryabledns.DefaultOptions.Timeout, "the client default this test pins")

	for _, flagValue := range []int{0, 5, 10} {
		require.Equal(t, retryabledns.DefaultOptions.Timeout, scanTimeout(&types.Options{Timeout: flagValue}),
			"a scan timeout of %ds must not lengthen the client default", flagValue)
		require.Equal(t, retryabledns.DefaultOptions.Timeout,
			(&Configuration{Timeout: time.Duration(flagValue) * time.Second}).effectiveTimeout(),
			"a client timeout of %ds must not lengthen the client default", flagValue)
	}

	require.Equal(t, time.Second, scanTimeout(&types.Options{Timeout: 1}), "a shorter scan timeout still bounds the query")
	require.Equal(t, time.Second, (&Configuration{Timeout: time.Second}).effectiveTimeout())

	var unset *Configuration
	require.Equal(t, retryabledns.DefaultOptions.Timeout, unset.effectiveTimeout(), "an unset timeout keeps the client default")
	require.Equal(t, retryabledns.DefaultOptions.Timeout, scanTimeout(nil))
}

// The scan's -timeout bounds a DNS query: a resolver that never answers must not
// hold the scan for the client's own default, which is longer than the timeout
// the user asked for.
func TestScanTimeoutBoundsASilentResolver(t *testing.T) {
	previousClient := normalClient
	previousPool := clientPool
	t.Cleanup(func() {
		normalClient = previousClient
		clientPool = previousPool
	})
	normalClient = nil
	clientPool = nil

	// a resolver that receives the query and never answers
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	var received atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, readErr := silent.ReadFrom(buf); readErr != nil {
				return
			}
			received.Add(1)
		}
	}()

	options := &types.Options{
		Timeout:               1,
		InternalResolversList: []string{silent.LocalAddr().String()},
	}
	client, err := Get(options, &Configuration{Retries: 1, Timeout: time.Second})
	require.NoError(t, err)

	start := time.Now()
	_, queryErr := client.Query("example.com", dns.TypeA)
	elapsed := time.Since(start)

	require.Error(t, queryErr, "a silent resolver has no answer to give")
	// Without a query at the resolver the wait below would only be timing a local
	// transport failure, which a query that never waited also produces.
	require.Positive(t, received.Load(), "the query must reach the resolver for this to measure a timeout, got %v", queryErr)
	require.GreaterOrEqual(t, elapsed, 800*time.Millisecond, "the query must wait for the scan timeout, not fail on the spot")
	require.Less(t, elapsed, 2*time.Second, "the query must be bounded by the scan timeout, not the client default")
}
