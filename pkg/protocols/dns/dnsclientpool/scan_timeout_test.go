package dnsclientpool

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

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
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, readErr := silent.ReadFrom(buf); readErr != nil {
				return
			}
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
	require.Less(t, elapsed, 2*time.Second, "the query must be bounded by the scan timeout, not the client default")
}
