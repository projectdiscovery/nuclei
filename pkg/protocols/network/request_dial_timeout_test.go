package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
)

// A dial that times out is not a cancelled scan: the scan's own context is
// still live, so the request reports its failure event and the warning that
// names the address, as a refused connection does.
func TestADialTimeoutStillReportsTheFailure(t *testing.T) {
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	// accept and stay silent, so the TLS handshake runs into the dial timeout
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: t.Name()})
	request := &Request{
		ID:      t.Name(),
		Address: []string{"tls://{{Hostname}}"},
		Inputs:  []*Input{{Data: "ping", Read: 4}},
	}
	require.NoError(t, request.Compile(executerOpts))

	var events atomic.Int32
	err = request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), listener.Addr().String()), nil, nil, func(event *output.InternalWrappedEvent) {
		events.Add(1)
	})
	require.Error(t, err)
	require.EqualValues(t, 1, events.Load(), "a dial timeout reported no failure event")
}
