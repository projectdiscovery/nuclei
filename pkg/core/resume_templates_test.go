package core //nolint:testpackage // it uses the unexported test helpers of the package

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/core/plan"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	resumeTemplateCount = 12
	// the first resumeFinished templates end before the scan is interrupted,
	// the two after them are the ones it holds
	resumeFinished = 4
)

// autoStrategy returns the strategy that the planner picks for one target and
// resumeTemplateCount templates of a default scan.
func autoStrategy(t *testing.T) scanstrategy.ScanStrategy {
	t.Helper()

	chosen := plan.Decide(plan.Input{Hosts: 1, Templates: resumeTemplateCount, Requests: 5000, BulkSize: 25}).Strategy
	require.Equal(t, scanstrategy.HostSpray.String(), chosen, "strategy auto picks")

	return scanstrategy.HostSpray
}

// manyTemplates returns the templates t01.. in list order. Those in holds hold
// on the target, and the others record their run.
func manyTemplates(mu *sync.Mutex, runs *[]string, holds map[string]*holdExecuter) []*templates.Template {
	tpls := make([]*templates.Template, 0, resumeTemplateCount)

	for i := range resumeTemplateCount {
		id := fmt.Sprintf("t%02d", i+1)

		var executer protocols.Executer = &recordingExecuter{path: id, mu: mu, runs: runs}
		if hold, ok := holds[id]; ok {
			executer = hold
		}

		//nolint:exhaustruct_v5 // zero values are the defaults
		tpls = append(tpls, &templates.Template{ID: id, Path: id, TotalRequests: 1, Executer: executer})
	}

	return tpls
}

// waitCompleted polls until the scan saves the template as completed.
func waitCompleted(t *testing.T, cfg *types.ResumeCfg, id string) {
	t.Helper()

	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if info, ok := cfg.Clone().Current[id]; ok && info.Completed {
			return
		}
	}

	t.Fatalf("%s was never saved as completed", id)
}

// interruptedTemplates runs a scan of one target and resumeTemplateCount
// templates with strategy, cancels it once the first resumeFinished templates
// ended and the next two are held, and returns the progress it saved.
func interruptedTemplates(t *testing.T, strategy scanstrategy.ScanStrategy) *types.ResumeCfg {
	t.Helper()

	var (
		runsMu sync.Mutex
		runs   []string
	)

	cfg := types.NewResumeCfg()
	engine, _ := newTaskEngine(strategy, nil, nil, cfg)
	engine.options.ExecutionOrder = types.ExecutionOrderPath

	holds := map[string]*holdExecuter{}
	release := sync.OnceFunc(func() {
		for _, hold := range holds {
			close(hold.release)
		}
	})
	t.Cleanup(release)

	for _, id := range []string{"t05", "t06"} {
		holds[id] = &holdExecuter{hold: "a", held: make(chan struct{}), release: make(chan struct{})}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan struct{})

	go func() {
		defer close(done)

		engine.ExecuteScanWithOpts(ctx, manyTemplates(&runsMu, &runs, holds), targetsOf("a"), true)
	}()

	for _, hold := range holds {
		select {
		case <-hold.held:
		case <-time.After(10 * time.Second):
			t.Fatal("the scan never reached the held templates")
		}
	}

	cancel()
	release()
	<-done

	runsMu.Lock()
	defer runsMu.Unlock()
	require.Len(t, runs, resumeFinished, "templates that ended before the interrupt")

	return resumeFromSaved(t, cfg)
}

// A resumed scan skips the templates that ended on every target before the
// interrupt, and runs the ones that didn't, whether the interrupted scan ran
// host-spray, which a default scan of a few targets and many templates does, or
// template-spray.
//
//nolint:paralleltest // each scan resets the shared HTTP responses of the process
func TestResumeSkipsFinishedTemplates(t *testing.T) {
	auto := autoStrategy(t)

	for _, first := range []scanstrategy.ScanStrategy{scanstrategy.HostSpray, scanstrategy.TemplateSpray} {
		t.Run("saved by "+first.String(), func(t *testing.T) {
			resumed := interruptedTemplates(t, first)

			var (
				runsMu sync.Mutex
				runs   []string
			)

			engine, _ := newTaskEngine(auto, nil, nil, resumed)
			engine.options.ExecutionOrder = types.ExecutionOrderPath
			engine.ExecuteScanWithOpts(context.Background(), manyTemplates(&runsMu, &runs, nil), targetsOf("a"), true)

			want := make([]string, 0, resumeTemplateCount-resumeFinished)
			for i := resumeFinished + 1; i <= resumeTemplateCount; i++ {
				want = append(want, fmt.Sprintf("t%02d@a", i))
			}

			assert.ElementsMatch(t, want, runs, "templates of the resumed scan")
		})
	}
}
