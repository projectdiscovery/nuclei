package core //nolint:testpackage // it uses the unexported test helpers of the package

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"github.com/stretchr/testify/require"
)

// refusingWriter is a sink that refuses every record.
type refusingWriter struct {
	output.Writer
	err error
}

func (w *refusingWriter) Write(*output.ResultEvent) error { return w.err }

// refusingExecuter stands for a protocol executer whose sink refused the result
// of one input: it produces a match and returns what writer.WriteResult reported,
// which is how a real executer reports a result it could not persist.
type refusingExecuter struct {
	refuseFor string
	out       output.Writer
}

func (r *refusingExecuter) Compile() error { return nil }
func (r *refusingExecuter) Requests() int  { return 1 }

func (r *refusingExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	if ctx.Input.MetaInput.Input != r.refuseFor {
		return true, nil
	}

	event := &output.InternalWrappedEvent{
		OperatorsResult: &operators.Result{Matched: true},
		Results:         []*output.ResultEvent{{TemplateID: resumeTemplateID}},
	}

	return writer.WriteResult(event, r.out, &testutils.MockProgressClient{}, nil)
}

func (r *refusingExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

// A target whose result the sink refused is not done. It stays in flight, the
// template is not marked complete, and the checkpoint says both, so the next
// -resume runs the target again instead of skipping a finding that was never
// written. The other targets are done and stay skipped.
func TestResumeKeepsATargetWhoseResultWasNotPersisted(t *testing.T) {
	inputs := []string{"one.test", "two.test", "three.test"}
	refused := uint32(1)

	resume := types.NewResumeCfg()
	engine, _ := newTaskEngine(scanstrategy.TemplateSpray, nil, downSet(nil), resume)
	executer := &refusingExecuter{
		refuseFor: inputs[refused],
		out:       &refusingWriter{err: errors.New("no space left on device")},
	}
	tpls := []*templates.Template{resumeTemplate(executer)}

	engine.ExecuteScanWithOpts(context.Background(), tpls, targetsOf(inputs...), true)

	current := resume.Current[resumeTemplateID]
	require.NotNil(t, current)
	require.False(t, current.IsCompleted(), "a template with an unpresisted result was marked complete")
	require.Equal(t, []uint32{refused}, slices.Sorted(maps.Keys(current.InFlight)),
		"the target left in flight is not the one whose result was not persisted")

	// the file the next scan reads has to say the same
	saved := resume.Snapshot()
	require.NotNil(t, saved.ResumeFrom[resumeTemplateID])
	require.False(t, saved.ResumeFrom[resumeTemplateID].IsCompleted(),
		"the checkpoint marks a template complete whose result was not persisted")
	require.Equal(t, []uint32{refused}, slices.Sorted(maps.Keys(saved.ResumeFrom[resumeTemplateID].InFlight)),
		"the checkpoint does not keep the target whose result was not persisted in flight")
}
