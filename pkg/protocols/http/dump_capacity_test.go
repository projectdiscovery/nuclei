package http

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A dump of a small request used to reserve room for eight kilobytes of headers
// the request does not have.
func TestDumpRequestReservesOnlyWhatItNeeds(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/a?b=1", nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "text/html")

	retryable, err := retryablehttp.FromRequest(req)
	require.NoError(t, err)

	dumped, err := dumpRequest(retryable, 0)
	require.NoError(t, err)
	require.NotEmpty(t, dumped.data)
	require.Less(t, cap(dumped.data), len(dumped.data)+1024,
		"a dump reserved room for headers the request does not carry")
}
