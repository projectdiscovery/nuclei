package ssl

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

// An ssl request to example.com pinned to a loopback address observes its dial
// under that pinned address, so the queue scheduler's limit for it grows.
func TestDialObservationUsesPinnedIP(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	require.NoError(t, err)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 5})
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-pinned-ip"})
	executerOpts.IsMultiProtocol = true
	executerOpts.QueueHostLimit = limit
	request := &Request{ID: "ssl-pinned-ip", Address: "{{Hostname}}"}
	require.NoError(t, request.Compile(executerOpts))

	meta := contextargs.NewMetaInput()
	meta.Input = "example.com:" + port
	meta.CustomIP = "127.0.0.1"
	input := contextargs.NewWithMetaInput(contextargs.WithCustomIP(context.Background(), meta), meta)
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.Equal(t, 3, limit.Limit("127.0.0.1"), "the dial raised the pinned address's limit")
	require.Equal(t, hostlimit.DefaultInitialLimit, limit.Limit("example.com"), "the hostname's state was untouched")
}
