package ssl

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestSSLAddressWithoutPortIsRefused covers an ssl template that builds its
// address from {{Host}} and {{Port}} against a target that names no port: the
// rendered address ends in a colon, which Go reads as port 0.
func TestSSLAddressWithoutPortIsRefused(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-empty-port"})
	request := &Request{ID: "ssl-empty-port", Address: "{{Host}}:{{Port}}"}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), "127.0.0.1"), nil, nil, func(*output.InternalWrappedEvent) {})
	t.Logf("today: %v", err)
	require.Error(t, err)
	require.Contains(t, err.Error(), "refusing to dial")
}

// TestSSLAddressWithPortStillConnects keeps the guard narrow: an address that
// names a port reaches a real TLS listener.
func TestSSLAddressWithPortStillConnects(t *testing.T) {
	var handshakes atomic.Int32
	address := serveTLS(t, "127.0.0.1:0", "localhost", &handshakes)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-with-port"})
	request := &Request{ID: "ssl-with-port", Address: "{{Host}}:{{Port}}"}
	require.NoError(t, request.Compile(executerOpts))

	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), address), nil, nil, func(*output.InternalWrappedEvent) {}))
	require.Equal(t, int32(1), handshakes.Load(), "an address with a port must still reach the listener")
}
