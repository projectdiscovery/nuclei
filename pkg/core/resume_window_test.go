package core //nolint:testpackage // it uses the unexported test helpers of the package

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// resumeWindowCfg is a checkpoint that says the target at position position was
// in flight when the scan was interrupted, as a saved file records it.
func resumeWindowCfg(position uint32) *types.ResumeCfg {
	cfg := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.ResumeFrom[resumeTemplateID] = &types.ResumeInfo{InFlight: map[uint32]struct{}{position: {}}}
	cfg.Compile()

	return cfg
}

// The positions of a checkpoint are indexes into the input list it was written
// for. When the list of this run is shorter than the position the checkpoint
// starts at, those positions point at targets this run does not have, and
// skipping them runs nothing at all: every input of the run is dropped without
// a single request. The checkpoint cannot describe this run, so it is ignored.
func TestResumeIgnoresAWindowPastTheInputList(t *testing.T) {
	// the checkpoint of a longer scan, interrupted while its sixth target ran
	cfg := resumeWindowCfg(5)

	ran := resumedRuns(cfg, []string{"a", "b", "c"}, nil)
	require.ElementsMatch(t, []string{"a", "b", "c"}, ran, "every input of this run has to run")
}

// A window that still points inside the list is this run's progress: the
// interrupted target and the ones after it run, the ones before it do not. The
// targets of a run execute concurrently, so which of them is recorded first is
// scheduling and not progress: the set is what this asserts, and ElementsMatch
// is how it says so.
func TestResumeKeepsAWindowInsideTheInputList(t *testing.T) {
	cfg := resumeWindowCfg(1)

	ran := resumedRuns(cfg, []string{"a", "b", "c"}, nil)
	require.ElementsMatch(t, []string{"b", "c"}, ran)
}
