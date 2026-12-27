package core

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A settled origin only has to be remembered, so one shared marker stands for
// all of them instead of an attempt per origin.
func TestSettledOriginsShareOneMarker(t *testing.T) {
	const origins = 500

	executer := &countingExecuter{}
	engine, template := originScopedEngine(t, executer, 4)

	values := make([]*contextargs.MetaInput, 0, origins)
	for i := 0; i < origins; i++ {
		values = append(values, &contextargs.MetaInput{Input: fmt.Sprintf("https://host-%d.example.com", i)})
	}
	targets := &fakeTargetProvider{values: values}

	var matched atomic.Bool
	engine.executeTemplateWithTargets(context.Background(), NewWorkPool(engine.GetWorkPoolConfig()), template, targets, &matched)

	entries, own := 0, 0
	engine.originScoped.Range(func(_, value any) bool {
		entries++
		if value != settledOrigin {
			own++
		}
		return true
	})
	if entries != origins {
		t.Fatalf("the scan kept %d entries, want %d", entries, origins)
	}
	if own != 0 {
		t.Fatalf("%d settled origins kept an attempt of their own, want the shared marker", own)
	}

	// the marker still keeps a second scan of the same origins from running them
	engine.executeTemplateWithTargets(context.Background(), NewWorkPool(engine.GetWorkPoolConfig()), template, targets, &matched)
	if got := executer.attempts.Load(); got != origins {
		t.Fatalf("%d attempts ran over two scans of %d origins, want %d", got, origins, origins)
	}
}
