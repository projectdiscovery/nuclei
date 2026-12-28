package nuclei

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestCloseKeepsProtocolStateAnotherEngineOwns pins the shared execution id:
// a second engine that finds the protocol state already there uses it without
// owning it, so its Close must leave the dialers of the first engine in place.
func TestCloseKeepsProtocolStateAnotherEngineOwns(t *testing.T) {
	opts := types.DefaultOptions()
	opts.ExecutionId = "sdk-close-shared-id"
	require.NoError(t, protocolinit.Init(opts))
	t.Cleanup(func() { protocolinit.Close(opts.ExecutionId) })
	require.NotNil(t, protocolstate.GetDialersWithId(opts.ExecutionId))

	// an engine that never initialized protocol state: init failed before that
	// block, or the state was already there and it did not create it
	engine := &NucleiEngine{opts: &types.Options{ExecutionId: opts.ExecutionId}, Logger: opts.Logger}
	engine.Close()

	require.NotNil(t, protocolstate.GetDialersWithId(opts.ExecutionId),
		"closing an engine that did not create the protocol state must not remove another engine's dialers")
}
