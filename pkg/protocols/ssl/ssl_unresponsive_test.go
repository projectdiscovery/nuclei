package ssl //nolint:testpackage // it builds the unexported Request

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

var errConnectionRefused = errors.New("connection refused")

const dialedAddress = "{{Hostname}}"

// lateDownCache reports every address as up for the first downAfter checks and
// as unresponsive after them, as when another template marks the address
// mid-run.
type lateDownCache struct {
	hosterrorscache.CacheInterface

	downAfter int32
	checks    atomic.Int32
}

func (c *lateDownCache) Check(string, *contextargs.Context) bool {
	return c.checks.Add(1) > c.downAfter
}

// A request that waits for a stream slot checks the address again after
// admission. When the address turns unresponsive while it waits, it is not
// dialed, the slot goes back, and the skip is returned.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestUnresponsiveAddressMarkedDuringStreamLimitWait(t *testing.T) {
	var dials atomic.Int32

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			dials.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	cache := hosterrorscache.New(1, hosterrorscache.DefaultMaxHostsCount, nil)
	t.Cleanup(cache.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-late-down"})
	executerOpts.HostErrorsCache = &lateDownCache{CacheInterface: cache, downAfter: 1}
	executerOpts.StreamLimit = hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})

	request := &Request{ID: "ssl-late-down", Address: dialedAddress}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), strings.TrimPrefix(server.URL, "https://"))
	err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})

	require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
	require.Zero(t, dials.Load(), "dialed an address marked down during the wait")
}

// A request checks the address it dials against the host errors cache. The
// engine does not skip an ssl template for a down address, because it cannot
// tell which address the template dials (#8203).
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestUnresponsiveDialedAddressIsSkipped(t *testing.T) {
	var dials atomic.Int32

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			dials.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	address := strings.TrimPrefix(server.URL, "https://")

	tests := []struct {
		name         string
		down         string
		errorMatcher bool
		wantDial     bool
	}{
		{name: "another address down", down: "127.0.0.1:443", wantDial: true},
		{name: "dialed address down", down: address, wantDial: false},
		{name: "dialed address down with error matcher", down: address, errorMatcher: true, wantDial: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dials.Store(0)

			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			cache := hosterrorscache.New(1, hosterrorscache.DefaultMaxHostsCount, nil)
			t.Cleanup(cache.Close)

			down := contextargs.NewWithInput(context.Background(), test.down)
			cache.MarkFailedOrRemove("http", down, errConnectionRefused)

			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-unresponsive"})
			executerOpts.HostErrorsCache = cache

			request := &Request{ID: "ssl-unresponsive", Address: dialedAddress}
			if test.errorMatcher {
				request.Operators = operators.Operators{
					Matchers: []*matchers.Matcher{{
						Type:   matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher},
						Errors: []string{"connection"},
					}},
				}
			}
			require.NoError(t, request.Compile(executerOpts))

			input := contextargs.NewWithInput(context.Background(), address)
			err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})

			if test.wantDial {
				require.NoError(t, err)
				require.Positive(t, dials.Load(), "did not dial an address that is not down")

				return
			}

			require.ErrorIs(t, err, hosterrorscache.ErrUnresponsiveHost)
			require.Zero(t, dials.Load(), "dialed an address marked down")
		})
	}
}
