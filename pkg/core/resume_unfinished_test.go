package core //nolint:testpackage // it uses the unexported test helpers of the package

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
)

// inputRecorder records the inputs it runs.
type inputRecorder struct {
	mu  sync.Mutex
	ran []string
}

func (c *inputRecorder) Compile() error { return nil }
func (c *inputRecorder) Requests() int  { return 1 }
func (c *inputRecorder) Execute(ctx *scan.ScanContext) (bool, error) {
	c.mu.Lock()
	c.ran = append(c.ran, ctx.Input.MetaInput.Input)
	c.mu.Unlock()
	return false, nil
}
func (c *inputRecorder) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

// reopeningExecuter reports a lost interaction result for one input while that
// input is still running, as the poll loop can, and then returns normally.
type reopeningExecuter struct {
	engine    *Engine
	reopenFor string
}

func (r *reopeningExecuter) Compile() error { return nil }
func (r *reopeningExecuter) Requests() int  { return 1 }
func (r *reopeningExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	if ctx.Input.MetaInput.Input == r.reopenFor {
		r.engine.InteractionResultNotPersisted(r.reopenFor, ctx.Input.InteractionOwner)
	}
	return false, nil
}
func (r *reopeningExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

func resumeKeyFor(strategy scanstrategy.ScanStrategy) string {
	if strategy == scanstrategy.HostSpray {
		return hostSprayResumeID
	}
	return resumeTemplateID
}

// A scan that went through every input but lost the result of an early target
// resumes that target only: the targets after it are done, and running them
// again writes their findings twice.
func TestResumeRepeatsOnlyTheTargetWhoseResultWasLost(t *testing.T) {
	inputs := []string{"one.test", "two.test", "three.test", "four.test"}
	for _, strategy := range []scanstrategy.ScanStrategy{scanstrategy.TemplateSpray, scanstrategy.HostSpray} {
		t.Run(strategy.String(), func(t *testing.T) {
			first := types.NewResumeCfg()
			engine, _ := newTaskEngine(strategy, nil, downSet(nil), first)
			refusing := &refusingExecuter{refuseFor: inputs[1], out: &refusingWriter{err: errors.New("no space left on device")}}
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(refusing)}, targetsOf(inputs...), true)

			resumed := resumeFromSaved(t, first)
			engine, _ = newTaskEngine(strategy, nil, downSet(nil), resumed)
			counting := &inputRecorder{}
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(counting)}, targetsOf(inputs...), true)

			require.Equal(t, []string{inputs[1]}, counting.ran, "the resume ran targets that were already done")
			require.True(t, resumed.Current[resumeKeyFor(strategy)].IsCompleted(), "the resumed scan finished the entry")
		})
	}
}

// An interaction result lost while its target is still running reopens that
// target, and the worker's normal return afterwards must not take it out of
// flight again.
func TestReopenedTargetSurvivesTheWorkerCleanup(t *testing.T) {
	inputs := []string{"one.test", "two.test", "three.test"}
	for _, strategy := range []scanstrategy.ScanStrategy{scanstrategy.TemplateSpray, scanstrategy.HostSpray} {
		t.Run(strategy.String(), func(t *testing.T) {
			cfg := types.NewResumeCfg()
			engine, _ := newTaskEngine(strategy, nil, downSet(nil), cfg)
			executer := &reopeningExecuter{engine: engine, reopenFor: inputs[2]}
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(executer)}, targetsOf(inputs...), true)

			current := cfg.Current[resumeKeyFor(strategy)]
			require.NotNil(t, current)
			require.False(t, current.IsCompleted(), "an entry with a reopened target was marked complete")
			require.Equal(t, []uint32{2}, slices.Sorted(maps.Keys(current.InFlight)),
				"the reopened target was taken out of flight by the worker that ran it")

			// and the next resume runs that target only
			resumed := resumeFromSaved(t, cfg)
			engine, _ = newTaskEngine(strategy, nil, downSet(nil), resumed)
			counting := &inputRecorder{}
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(counting)}, targetsOf(inputs...), true)
			require.Equal(t, []string{inputs[2]}, counting.ran, "the resume ran targets that were already done")
		})
	}
}

// A lost interaction that arrives after the template went through all its
// inputs reopens one target, and the resume runs only that one.
func TestReopenAfterCompletionResumesOnlyThatTarget(t *testing.T) {
	inputs := []string{"one.test", "two.test", "three.test", "four.test"}
	cfg := types.NewResumeCfg()
	engine, _ := newTaskEngine(scanstrategy.TemplateSpray, nil, downSet(nil), cfg)
	engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(&inputRecorder{})}, targetsOf(inputs...), true)
	require.True(t, cfg.Current[resumeTemplateID].IsCompleted())

	engine.InteractionResultNotPersisted(inputs[0], &contextargs.InteractionOwner{ResumeKey: resumeTemplateID, Index: 0})

	resumed := resumeFromSaved(t, cfg)
	engine, _ = newTaskEngine(scanstrategy.TemplateSpray, nil, downSet(nil), resumed)
	counting := &inputRecorder{}
	engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(counting)}, targetsOf(inputs...), true)
	require.Equal(t, []string{inputs[0]}, counting.ran, "the resume ran targets that were already done")
}

// acceptingWriter is an output that takes every record.
type acceptingWriter struct{ output.Writer }

func (acceptingWriter) Write(*output.ResultEvent) error { return nil }

// refusingReport is a reporting client whose exporter refuses every result, as
// a -jle file on a full disk does.
type refusingReport struct {
	reporting.Client

	err error
}

func (r *refusingReport) CreateIssue(*output.ResultEvent) error { return r.err }

// exportRefusingExecuter matches every input, and the report exporter refuses
// the result of one of them while the output takes it.
type exportRefusingExecuter struct {
	refuseFor string
}

func (e *exportRefusingExecuter) Compile() error { return nil }
func (e *exportRefusingExecuter) Requests() int  { return 1 }
func (e *exportRefusingExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	if ctx.Input.MetaInput.Input != e.refuseFor {
		return true, nil
	}
	event := &output.InternalWrappedEvent{
		OperatorsResult: &operators.Result{Matched: true},
		Results:         []*output.ResultEvent{{TemplateID: resumeTemplateID}},
	}
	return writer.WriteResult(event, acceptingWriter{}, &testutils.MockProgressClient{},
		&refusingReport{err: &reporting.ExporterError{Err: errors.New("no space left on device")}})
}
func (e *exportRefusingExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

// A result the -jle exporter refused keeps its target for the resume like a
// result the output refused, and the resume runs that target only.
func TestResumeRepeatsATargetWhoseReportExportFailed(t *testing.T) {
	inputs := []string{"one.test", "two.test", "three.test"}
	for _, strategy := range []scanstrategy.ScanStrategy{scanstrategy.TemplateSpray, scanstrategy.HostSpray} {
		t.Run(strategy.String(), func(t *testing.T) {
			first := types.NewResumeCfg()
			engine, _ := newTaskEngine(strategy, nil, downSet(nil), first)
			executer := &exportRefusingExecuter{refuseFor: inputs[1]}
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(executer)}, targetsOf(inputs...), true)

			current := first.Current[resumeKeyFor(strategy)]
			require.False(t, current.IsCompleted(), "an entry whose report export failed was marked complete")
			require.Equal(t, []uint32{1}, slices.Sorted(maps.Keys(current.InFlight)),
				"the target whose report export failed is not in flight")

			resumed := resumeFromSaved(t, first)
			engine, _ = newTaskEngine(strategy, nil, downSet(nil), resumed)
			counting := &inputRecorder{}
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(counting)}, targetsOf(inputs...), true)
			require.Equal(t, []string{inputs[1]}, counting.ran, "the resume did not run only the target whose report export failed")
		})
	}
}

// cancelAfterFirstTargets waits for the scan to be cancelled after the first
// target is handed to a worker, so the remaining targets are never iterated.
type cancelAfterFirstTargets struct {
	*fakeTargetProvider
	ctx context.Context
}

func (p *cancelAfterFirstTargets) Iterate(cb func(*contextargs.MetaInput) bool) {
	for i, value := range p.values {
		if i == 1 {
			<-p.ctx.Done()
		}
		if !cb(value) {
			return
		}
	}
}

// cancellingWriter refuses the record and cancels the scan, as a failing sink
// or caller can.
type cancellingWriter struct {
	output.Writer
	cancel context.CancelFunc
}

func (w *cancellingWriter) Write(*output.ResultEvent) error {
	w.cancel()
	return errors.New("no space left on device")
}

// A write failure that cancels the scan before the loop reaches the later
// inputs leaves those inputs unprocessed and out of flight. The cancelled
// template must not record InputsDone, or a resume skips the inputs it never
// ran.
func TestResumeRepeatsUnreachedInputsAfterCancelledWriteFailure(t *testing.T) {
	inputs := []string{"one.test", "two.test", "three.test"}
	for _, strategy := range []scanstrategy.ScanStrategy{scanstrategy.TemplateSpray, scanstrategy.HostSpray} {
		t.Run(strategy.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			first := types.NewResumeCfg()
			engine, _ := newTaskEngine(strategy, nil, downSet(nil), first)
			out := &cancellingWriter{cancel: cancel}
			executer := &refusingExecuter{refuseFor: inputs[0], out: out}
			targets := &cancelAfterFirstTargets{fakeTargetProvider: targetsOf(inputs...), ctx: ctx}
			engine.ExecuteScanWithOpts(ctx, []*templates.Template{resumeTemplate(executer)}, targets, true)

			current := first.Current[resumeKeyFor(strategy)]
			require.NotNil(t, current)
			require.False(t, current.IsCompleted(), "a cancelled entry was marked complete")
			require.False(t, current.GetInputsDone(), "a cancelled entry marked all inputs done")
			require.Equal(t, []uint32{0}, slices.Sorted(maps.Keys(current.InFlight)),
				"the first target is not in flight")

			resumed := resumeFromSaved(t, first)
			engine, _ = newTaskEngine(strategy, nil, downSet(nil), resumed)
			counting := &inputRecorder{}
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{resumeTemplate(counting)}, targetsOf(inputs...), true)
			require.ElementsMatch(t, inputs, counting.ran, "the resume skipped inputs the cancelled scan never reached")
		})
	}
}
