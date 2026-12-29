package automaticscan

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scanTargets runs the template on each target with an engine of its own, as
// the automatic scan does, and returns how many runs the template made.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func scanTargets(t *testing.T, resume *types.ResumeCfg, targets ...string) int32 {
	t.Helper()

	options := &types.Options{BulkSize: 1, TemplateThreads: 1, Logger: gologger.DefaultLogger}
	shared := &protocols.ExecutorOptions{Options: options, ResumeCfg: resume}
	service := &Service{opts: shared, target: provider.NewSimpleInputProviderWithUrls("", targets...)}
	executer := &countingExecuter{}

	for _, target := range targets {
		engine := core.New(options)
		execOptions := service.targetOptions()
		require.NotSame(t, shared, execOptions, "the shared options are copied, not changed")
		engine.SetExecuterOptions(execOptions)

		tpl := &templates.Template{ID: "t1", Path: "t1", TotalRequests: 1, Executer: executer}
		engine.ExecuteScanWithOpts(t.Context(), []*templates.Template{tpl}, provider.NewSimpleInputProviderWithUrls("", target), true)
	}

	return executer.runs.Load()
}

// completed returns the progress of a scan that completed the template.
//
//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
func completed() *types.ResumeCfg {
	cfg := types.NewResumeCfg()
	cfg.ResumeFrom["t1"] = &types.ResumeInfo{Completed: true}
	cfg.Compile()

	return cfg
}

// Progress that says a template completed on one target must not skip it on
// another, and a target's own run must not save what it completed for the
// others. A scan of one target still resumes.
//
//nolint:paralleltest // each scan resets the shared HTTP responses of the process
func TestTargetsDoNotShareResumeProgress(t *testing.T) {
	t.Run("loaded progress skips nothing on several targets", func(t *testing.T) {
		assert.EqualValues(t, 2, scanTargets(t, completed(), "a.example", "b.example"), "runs")
	})

	t.Run("a target saves nothing for the others", func(t *testing.T) {
		cfg := types.NewResumeCfg()
		assert.EqualValues(t, 2, scanTargets(t, cfg, "a.example", "b.example"), "runs")
		assert.Empty(t, cfg.Clone().Current, "progress saved by the targets")
	})

	t.Run("one target still resumes", func(t *testing.T) {
		assert.EqualValues(t, 0, scanTargets(t, completed(), "a.example"), "runs")
	})

	t.Run("one target saves its progress", func(t *testing.T) {
		cfg := types.NewResumeCfg()
		assert.EqualValues(t, 1, scanTargets(t, cfg, "a.example"), "runs")
		require.Contains(t, cfg.Clone().Current, "t1", "progress saved by the target")
		assert.True(t, cfg.Clone().Current["t1"].Completed, "completed")
	})
}
