package websocket

import (
	"context"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestWebSocketRequestRefusesADeniedAddressBeforeDialing guards the call site: a
// dialer handed in by an embedder carries no deny list, so the request has to ask
// the scan's policy before it dials. Dropping the CheckDialAddress call keeps the
// address policy tests green, because they never run a request.
func TestWebSocketRequestRefusesADeniedAddressBeforeDialing(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.ExcludeTargets = goflags.StringSlice{"10.0.0.0/8"}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var dialMu sync.Mutex
	var dialed []string
	dialerOptions := fastdialer.DefaultOptions
	dialerOptions.OnBeforeDial = func(hostname, ip, port string) {
		dialMu.Lock()
		defer dialMu.Unlock()
		dialed = append(dialed, ip)
	}
	dialer, err := fastdialer.NewDialer(dialerOptions)
	require.NoError(t, err)
	t.Cleanup(func() { dialer.Close() })

	request := &Request{
		ID:      "policy-dial-ws",
		Address: "ws://{{Hostname}}/",
		Inputs:  []*Input{{Data: "ping", Name: "first"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-websocket-policy-dial",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.IsMultiProtocol = true
	executerOpts.CustomFastdialer = dialer
	require.NoError(t, request.Compile(executerOpts))

	ctxArgs := contextargs.NewWithInput(context.Background(), "ws://10.0.0.5:6379/")
	err = request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {})
	require.ErrorContains(t, err, "refused by the scan's network policy")

	dialMu.Lock()
	defer dialMu.Unlock()
	require.NotContains(t, dialed, "10.0.0.5", "the refused address reached the dialer")
}
