package core //nolint:testpackage // it uses the unexported test helpers of the package

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resumedQueueRuns returns the inputs a queue scan resumed from cfg runs the
// template on.
func resumedQueueRuns(t *testing.T, cfg *types.ResumeCfg, inputs []string) []string {
	t.Helper()

	var (
		mu   sync.Mutex
		runs []string
	)

	engine, recorder := newTaskEngine(scanstrategy.Queue, nil, nil, cfg)
	executer := &recordingExecuter{path: resumeTemplateID, mu: &mu, runs: &runs}
	tpls := []*templates.Template{resumeTemplate(executer)}
	engine.ExecuteScanWithOpts(context.Background(), tpls, targetsOf(inputs...), true)
	assert.Equal(t, recorder.total.Load(), recorder.done.Load(), "tasks that didn't end")

	ran := make([]string, 0, len(runs))
	for _, run := range runs {
		ran = append(ran, strings.TrimPrefix(run, resumeTemplateID+"@"))
	}
	return ran
}

// A queue checkpoint's positions index the input list of the scan that wrote
// it, so a window that starts past this run's list is ignored like the other
// strategies' windows.
func TestQueueResumeIgnoresAWindowPastTheInputList(t *testing.T) {
	cfg := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.ResumeFrom[queueResumeID] = &types.ResumeInfo{InFlight: map[uint32]struct{}{5: {}}}
	cfg.Compile()

	ran := resumedQueueRuns(t, cfg, []string{"a", "b", "c"})
	require.ElementsMatch(t, []string{"a", "b", "c"}, ran, "every input of this run has to run")
}

// A queue window that starts inside the list still skips the targets before it.
func TestQueueResumeKeepsAWindowInsideTheInputList(t *testing.T) {
	cfg := types.NewResumeCfg()
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	cfg.ResumeFrom[queueResumeID] = &types.ResumeInfo{InFlight: map[uint32]struct{}{1: {}}}
	cfg.Compile()

	ran := resumedQueueRuns(t, cfg, []string{"a", "b", "c"})
	require.ElementsMatch(t, []string{"b", "c"}, ran)
}
