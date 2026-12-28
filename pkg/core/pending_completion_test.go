package core

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// heldCompletion returns a completion decision of the shape the spray loops hold
// back when they produce interaction traffic.
func heldCompletion(info *types.ResumeInfo) func() {
	return func() {
		info.Lock()
		info.Completed = true
		info.Unlock()
	}
}

// A completion held back for interaction traffic is committed once the client
// has drained, so a scan whose interactions all landed still completes.
func TestHeldCompletionCommitsAfterTheDrain(t *testing.T) {
	engine := &Engine{}
	info := &types.ResumeInfo{}
	engine.deferCompletion(heldCompletion(info))

	engine.CommitPendingCompletions()
	require.True(t, info.IsCompleted(), "a held completion must be committed once the interactions drained")
}

// A lost interaction result leaves the targets of the scan resumable: nothing
// that was held back is committed.
func TestHeldCompletionIsDroppedWhenAResultWasLost(t *testing.T) {
	engine := &Engine{}
	info := &types.ResumeInfo{}
	engine.deferCompletion(heldCompletion(info))

	engine.InteractionResultNotPersisted("example.com")
	engine.CommitPendingCompletions()

	require.False(t, info.IsCompleted(), "a lost interaction result must leave the targets resumable")
}

// A scan with no interactsh client registers nothing, so every execution takes
// the immediate completion path it took before this change.
func TestNoInteractionTrafficWithoutAClient(t *testing.T) {
	engine := &Engine{}
	require.Equal(t, int64(0), engine.interactshRegistered())
}
