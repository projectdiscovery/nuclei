package http

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// serve accepts connections on a local port and hands each to handle.
func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	return listener.Addr().String()
}

// readThen reads the request, then does finish with the connection.
func readThen(finish func(net.Conn)) func(net.Conn) {
	return func(conn net.Conn) {
		_, _ = conn.Read(make([]byte, 4096))
		finish(conn)
	}
}

// The host errors cache is fed the errors nuclei's http stack really returns
// for each way a host can fail. With MaxHostError at 1, a counted failure
// skips the host at once, so Check shows whether it was counted.
//
//nolint:paralleltest // shares the protocol state testutils.Init sets up
func TestHostErrorClassificationOfRealFailures(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	timeouts := *options.GetTimeouts()
	timeouts.HttpTimeout = 500 * time.Millisecond
	options.SetTimeouts(&timeouts)
	options.Retries = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	closedPort, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	refused := closedPort.Addr().String()
	require.NoError(t, closedPort.Close())

	tlsDrop := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}))
	tlsDrop.TLS = &tls.Config{} //nolint:gosec // a local test server
	tlsDrop.StartTLS()
	t.Cleanup(tlsDrop.Close)

	tests := []struct {
		name      string
		target    string
		unsafe    bool
		counted   bool
		permanent bool
	}{
		{name: "refused", target: "http://" + refused, counted: true, permanent: true},
		{name: "dropped over http", target: "http://" + serve(t, readThen(func(c net.Conn) { _ = c.Close() })), counted: true},
		{name: "dropped over tls", target: tlsDrop.URL, counted: true},
		{name: "reset", target: "http://" + serve(t, readThen(func(c net.Conn) {
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		})), counted: true},
		{name: "no answer", target: "http://" + serve(t, func(c net.Conn) {
			time.Sleep(2 * time.Second)
			_ = c.Close()
		}), counted: true},
		{name: "raw request dropped", target: "http://" + serve(t, readThen(func(c net.Conn) { _ = c.Close() })), unsafe: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cache := hosterrorscache.New(1, hosterrorscache.DefaultMaxHostsCount, nil)
			executerOpts := testutils.NewMockExecuterOptions(options, nil)
			executerOpts.HostErrorsCache = cache
			// as an http template sets it; only http failures are counted
			executerOpts.ProtocolType = templateTypes.HTTPProtocol
			//nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
			request := &Request{Raw: []string{"GET /x HTTP/1.1\nHost: {{Hostname}}\n\n"}, Unsafe: test.unsafe}
			require.NoError(t, request.Compile(executerOpts))

			ctx := contextargs.NewWithInput(t.Context(), test.target)
			_ = request.ExecuteWithResults(ctx, make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})

			assert.Equal(t, test.counted, cache.Check("http", contextargs.NewWithInput(t.Context(), test.target)), "counted")
			if test.counted {
				assert.Equal(t, test.permanent, checkPermanent(cache, test.target), "permanent")
			}
		})
	}
}

// checkPermanent reports whether the cache holds target as permanently
// unresponsive: with a fresh threshold no ordinary failure would skip it.
func checkPermanent(cache *hosterrorscache.Cache, target string) bool {
	cache.MaxHostError = 1 << 30
	return cache.Check("http", contextargs.NewWithInput(context.Background(), target))
}
