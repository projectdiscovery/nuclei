package whois

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/openrdap/rdap"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/whois/rdapclientpool"
)

// rdapClient returns a whois client for the test execution.
func rdapClient(t *testing.T) *rdapclientpool.Client {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 30
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	client, err := rdapclientpool.Get(options, nil)
	require.NoError(t, err)
	return client
}

// TestRDAPResponseIsBounded covers what a remote RDAP server can make the scanner
// read. The response body used to be read whole, whatever its size, so a server
// could decide how much memory a scan uses.
//
//nolint:paralleltest // the fixtures share the package's global options
func TestRDAPResponseIsBounded(t *testing.T) {
	t.Run("a response past the limit is refused", func(t *testing.T) {
		var written atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/rdap+json")
			w.WriteHeader(http.StatusOK)
			chunk := make([]byte, 1<<20)
			for i := range chunk {
				chunk[i] = 'a'
			}
			// Far more than the limit, so the read has to stop short of it. The
			// offer is well past twice the limit because the assertion below is
			// on what the server could write, and bytes the client never reads
			// still sit in the two socket buffers for a while: on macOS a 32MB
			// offer let the server write 16MB before it blocked, the 10MB the
			// client read plus 6MB of buffering (job 162052569958).
			for i := 0; i < 64; i++ {
				n, err := w.Write(chunk)
				written.Add(int64(n))
				if err != nil {
					return
				}
			}
		}))
		t.Cleanup(server.Close)

		serverURL, err := url.Parse(server.URL)
		require.NoError(t, err)

		request := rdap.NewAutoRequest("example.com")
		request.Server = serverURL

		_, err = rdapClient(t).Do(context.Background(), request)
		require.ErrorIs(t, err, rdapclientpool.ErrResponseTooLarge,
			"a response past the limit has to be reported, not returned as a body")

		// The server may have written more than was read, since the connection
		// is closed under it and a socket buffer holds the difference, but it
		// cannot have written the whole response unless the client read it.
		require.Less(t, written.Load(), int64(64<<20),
			"the whole response was read past the limit")
	})

	t.Run("a normal response is unchanged", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.com","status":["active"]}`))
		}))
		t.Cleanup(server.Close)

		serverURL, err := url.Parse(server.URL)
		require.NoError(t, err)

		request := rdap.NewAutoRequest("example.com")
		request.Server = serverURL

		response, err := rdapClient(t).Do(context.Background(), request)
		require.NoError(t, err, "a small RDAP response must still be answered")
		require.NotNil(t, response)
		require.NotNil(t, response.Object, "the response body was not decoded")
	})
}
