package core //nolint:testpackage // it uses the unexported resume helpers of the package

import (
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

type warningCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *warningCapture) Write(data []byte, _ levels.Level) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, string(data))
}

func (c *warningCapture) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.lines, "\n")
}

func engineWithWarningLog(t *testing.T, entries map[string]*types.ResumeInfo) (*Engine, *warningCapture) {
	t.Helper()
	capture := &warningCapture{}
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = &gologger.Logger{}
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(capture)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() { gologger.DefaultLogger = previous })

	engine := engineWithProgress(entries)
	engine.Logger = gologger.DefaultLogger
	return engine, capture
}

// completedEntry returns a progress entry the way a finished spray loop leaves
// it: completed, with nothing in flight.
func completedEntry() *types.ResumeInfo {
	info := &types.ResumeInfo{Completed: true}
	info.InitInFlight()

	return info
}

// engineWithProgress returns an engine whose scan has saved the progress of the
// entries given, keyed the way the spray loops key it.
func engineWithProgress(entries map[string]*types.ResumeInfo) *Engine {
	cfg := types.NewResumeCfg()
	for key, info := range entries {
		cfg.Current[key] = info
	}

	return &Engine{executerOpts: &protocols.ExecutorOptions{ResumeCfg: cfg}}
}

// A result that could not be written reopens the target that registered the
// interaction, and only that one: every other template keeps the completion it
// earned, so a scan that loses one interaction does not rerun the whole scan.
func TestLostInteractionReopensOnlyItsOwnTarget(t *testing.T) {
	lost := completedEntry()
	other := completedEntry()
	engine := engineWithProgress(map[string]*types.ResumeInfo{"oob.yaml": lost, "plain.yaml": other})

	engine.InteractionResultNotPersisted("https://example.com", &contextargs.InteractionOwner{ResumeKey: "oob.yaml", Index: 4})

	require.False(t, lost.IsCompleted(), "the template that lost a result is not complete")
	require.True(t, lost.IsInFlight(4), "the target that registered the interaction is in flight again")
	require.Len(t, lost.InFlight, 1, "no other target of that template is reopened")
	require.True(t, other.IsCompleted(), "a template that lost nothing stays complete")
}

// The reopen is what the resume file is built from: the target it names is the
// only one the next scan runs, instead of the template being skipped as done.
func TestReopenedTargetIsTheOnlyOneAResumeRuns(t *testing.T) {
	lost := completedEntry()
	engine := engineWithProgress(map[string]*types.ResumeInfo{"oob.yaml": lost})

	engine.InteractionResultNotPersisted("https://example.com", &contextargs.InteractionOwner{ResumeKey: "oob.yaml", Index: 4})

	saved := engine.executerOpts.ResumeCfg.Snapshot()
	saved.Compile()

	info := saved.ResumeFrom["oob.yaml"]
	require.NotNil(t, info)
	require.False(t, info.Completed, "the entry is not saved as complete")
	require.Equal(t, uint32(4), info.GetSkipUnder(), "the resume starts at the target that lost its result")
	require.Equal(t, uint32(4), info.GetDoAbove(), "and ends there")
}

// A target that is still in flight for another reason keeps its position: the
// reopen adds to what the entry holds instead of replacing it.
func TestReopenKeepsTheTargetsAlreadyInFlight(t *testing.T) {
	info := completedEntry()
	info.Completed = false
	info.InFlight[2] = struct{}{}
	engine := engineWithProgress(map[string]*types.ResumeInfo{"oob.yaml": info})

	engine.InteractionResultNotPersisted("https://example.com", &contextargs.InteractionOwner{ResumeKey: "oob.yaml", Index: 7})

	require.True(t, info.IsInFlight(2), "a target that was already in flight is kept")
	require.True(t, info.IsInFlight(7), "the target of the lost result is added")
}

// An execution the scan saves no progress for, such as a self-contained
// template, has no entry to reopen, and the report says so rather than claiming
// a target is resumable.
func TestLostInteractionWithoutAnOwnerReportsNoProgress(t *testing.T) {
	engine := engineWithProgress(nil)

	require.NotPanics(t, func() {
		engine.InteractionResultNotPersisted("https://example.com", nil)
	})
	require.Empty(t, engine.executerOpts.ResumeCfg.Current, "no entry is created for an execution that has none")
}

// The resumable wording is only for a target that was actually put back in
// flight. An interaction with no owner or no saved progress has nothing to
// resume, including when the input name is empty.
func TestLostInteractionMessageResumableOnlyWhenReopened(t *testing.T) {
	t.Run("empty input without owner", func(t *testing.T) {
		engine, capture := engineWithWarningLog(t, nil)
		engine.InteractionResultNotPersisted("", nil)
		require.Contains(t, capture.text(), "no progress is saved")
		require.NotContains(t, capture.text(), "stays resumable")
	})

	t.Run("input without owner", func(t *testing.T) {
		engine, capture := engineWithWarningLog(t, nil)
		engine.InteractionResultNotPersisted("https://example.com", nil)
		require.Contains(t, capture.text(), "no progress is saved")
		require.NotContains(t, capture.text(), "stays resumable")
	})

	t.Run("reopened target", func(t *testing.T) {
		engine, capture := engineWithWarningLog(t, map[string]*types.ResumeInfo{"oob.yaml": completedEntry()})
		engine.InteractionResultNotPersisted("https://example.com", &contextargs.InteractionOwner{ResumeKey: "oob.yaml", Index: 4})
		require.Contains(t, capture.text(), "stays resumable")
		require.NotContains(t, capture.text(), "no progress is saved")
	})
}
