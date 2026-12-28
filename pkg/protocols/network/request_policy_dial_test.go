package network

import (
	"context"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestNetworkRequestRefusesADeniedAddressBeforeDialing guards the call site: a
// dialer handed in by an embedder carries no deny list, so the request has to ask
// the scan's policy before it dials. Dropping the CheckDialAddress call keeps the
// address policy tests green, because they never run a request.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestNetworkRequestRefusesADeniedAddressBeforeDialing(t *testing.T) {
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

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-policy-dial"})
	executerOpts.CustomFastdialer = dialer

	request := &Request{
		ID:      "network-policy-dial",
		Address: []string{"{{Hostname}}"},
		Inputs:  []*Input{{Data: "ping\n"}},
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "10.0.0.5:6379")
	err = request.ExecuteWithResults(target, output.InternalEvent{}, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorContains(t, err, "refused by the scan's network policy")

	dialMu.Lock()
	defer dialMu.Unlock()
	require.NotContains(t, dialed, "10.0.0.5", "the refused address reached the dialer")
}
