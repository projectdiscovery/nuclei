package net

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// TestDialRejectsAddressWithoutPort covers an address whose port is empty or
// zero. Go reads the empty port as port 0, so a dial sends a SYN to port 0 and
// the template waits for a target that was never asked.
func TestDialRejectsAddressWithoutPort(t *testing.T) {
	opts := &types.Options{ExecutionId: "net-dial-empty-port-" + t.Name()}
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

	ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId) // nolint: staticcheck

	for _, address := range []string{"127.0.0.1:", "[::1]:", "127.0.0.1:0"} {
		t.Run(address, func(t *testing.T) {
			_, err := Dial(ctx, "tcp", address)
			require.Error(t, err)
			require.Contains(t, err.Error(), "refusing to dial")
		})
	}
}

// TestOpenTLSRejectsAddressWithoutPort covers the TLS entry point, which dials
// through Fastdialer directly when no proxy and no explicit ServerName are set,
// so it does not reach Dial.
func TestOpenTLSRejectsAddressWithoutPort(t *testing.T) {
	opts := &types.Options{ExecutionId: "net-tls-empty-port-" + t.Name()}
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

	ctx := context.WithValue(context.Background(), "executionId", opts.ExecutionId) // nolint: staticcheck

	for _, address := range []string{"127.0.0.1:", "127.0.0.1:0"} {
		t.Run(address, func(t *testing.T) {
			_, err := OpenTLS(ctx, "tcp", address)
			require.Error(t, err)
			require.Contains(t, err.Error(), "refusing to dial")
		})
	}
}
