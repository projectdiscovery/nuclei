package network //nolint:testpackage // it uses the unexported request helpers of this package

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// runAddressRequest runs a network request whose template address is address
// against target, and returns the error of the execution.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func runAddressRequest(t *testing.T, target, address string) error {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-empty-port"})

	request := &Request{
		ID:       "network-empty-port",
		Address:  []string{address},
		ReadSize: 2,
	}
	require.NoError(t, request.Compile(executerOpts))

	transformed := input.NewHelper().Transform(target, templateTypes.NetworkProtocol)

	ctx := contextargs.NewWithInput(context.Background(), transformed)

	return request.ExecuteWithResults(ctx, output.InternalEvent{}, output.InternalEvent{},
		func(*output.InternalWrappedEvent) {})
}

// TestEmptyPortAddressIsNotDialed covers a template that builds its address
// from {{Host}} and {{Port}} against a target that names no port. The rendered
// address ends in a colon, which Go reads as port 0, so the kernel sends a SYN
// to port 0 and the request never reaches the target.
func TestEmptyPortAddressIsNotDialed(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		address string
	}{
		{name: "host and port variables with a bare host target", target: "127.0.0.1", address: "{{Host}}:{{Port}}"},
		{name: "address with a trailing colon", target: "127.0.0.1", address: "{{Hostname}}:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runAddressRequest(t, tt.target, tt.address)
			require.Error(t, err)
			require.Contains(t, err.Error(), "refusing to dial")
		})
	}
}

// TestAddressWithPortIsDialed keeps the guard narrow: an address that names a
// port still reaches the server.
func TestAddressWithPortIsDialed(t *testing.T) {
	port := serveReply(t, okReply)

	require.NoError(t, runAddressRequest(t, "127.0.0.1:"+port, "{{Host}}:{{Port}}"))
}
