package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// A read-all request that follows a step read must not lose the bytes the server
// sent: the connection deadline set for the exchange is shorter than the read
// timeout on a scan whose -timeout is small, and the read that runs into it
// reports the timeout instead of the data it had.
func TestReadAllAfterAStepReadKeepsTheBytesAfterTheDeadline(t *testing.T) {
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var data [4]byte
		if _, err := io.ReadFull(conn, data[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte("pong"))
		time.Sleep(1200 * time.Millisecond)
		_, _ = conn.Write([]byte("MARKER"))
		<-t.Context().Done()
	}()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: t.Name()})
	request := &Request{
		ID:      t.Name(),
		Address: []string{"{{Hostname}}"},
		Inputs:  []*Input{{Data: "ping", Read: 4}},
		ReadAll: true,
	}
	require.NoError(t, request.Compile(executerOpts))
	request.options.Options.SetTimeouts(&types.Timeouts{TcpReadTimeout: 1500 * time.Millisecond})

	var got atomic.Value
	err = request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), listener.Addr().String()), nil, nil, func(event *output.InternalWrappedEvent) {
		if event != nil && event.OperatorsResult == nil {
			got.Store(event)
		}
	})
	require.NoError(t, err)

	event, _ := got.Load().(*output.InternalWrappedEvent)
	require.NotNil(t, event, "the request reported no event")
	body, _ := event.InternalEvent["data"].(string)
	require.Contains(t, body, "MARKER", "the bytes the server sent after the connection deadline were dropped")
}
