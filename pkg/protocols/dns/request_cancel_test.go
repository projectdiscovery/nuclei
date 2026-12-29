package dns //nolint:testpackage // it builds the unexported request of this package

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
)

// A resolver that never answers holds the query until the dns timeout. When the
// scan is cancelled first, the request has to return then.
func TestDNSStopsOnCancel(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 3
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "dns-cancel",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	request := &Request{
		ID:          "dns-cancel",
		RequestType: DNSRequestTypeHolder{DNSRequestType: A},
		Class:       "INET",
		Retries:     1,
		Name:        "{{FQDN}}",
		Resolvers:   []string{"udp:" + silent.LocalAddr().String()},
	}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		input := contextargs.NewWithInput(ctx, "example.com")
		done <- request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	}()
	time.Sleep(50 * time.Millisecond)
	cancelled := time.Now()
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, time.Since(cancelled), 500*time.Millisecond, "the query kept running after the scan was cancelled")
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("the query was still waiting 2.5s after the scan was cancelled")
	}
}
