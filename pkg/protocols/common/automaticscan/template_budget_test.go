package automaticscan

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// -as builds one engine per target, so -c has to be one budget the engines
// share. Taken per engine it becomes a per-host budget and the run schedules
// -bs x -c templates at once, 625 on the defaults.
func TestAutomaticScanSharesOneTemplateBudget(t *testing.T) {
	options := &types.Options{TemplateThreads: 2, BulkSize: 4}
	service := &Service{opts: &protocols.ExecutorOptions{Options: options}}
	restore := service.shareTemplateBudget()
	defer restore()

	// the engines are built from copies of these options
	first := service.opts.Copy().Options
	second := service.opts.Copy().Options

	require.NoError(t, first.AcquireTemplateThread(context.Background()))
	require.NoError(t, second.AcquireTemplateThread(context.Background()))

	// the budget of two is now full, whichever engine asks next
	blocked := make(chan error, 1)
	go func() { blocked <- first.AcquireTemplateThread(context.Background()) }()
	select {
	case err := <-blocked:
		t.Fatalf("a third template started while the budget of %d was full: %v", options.TemplateThreads, err)
	case <-time.After(50 * time.Millisecond):
	}

	second.ReleaseTemplateThread()
	select {
	case err := <-blocked:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("the freed slot was not handed to the engine that was waiting")
	}
	first.ReleaseTemplateThread()
}

// The budget follows -c, and an unset -c leaves the engines on their own
// default instead of installing a budget of zero that would stop every template.
func TestAutomaticScanTemplateBudgetFollowsTemplateThreads(t *testing.T) {
	service := &Service{opts: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 1}}}
	restore := service.shareTemplateBudget()
	defer restore()

	first := service.opts.Copy().Options
	second := service.opts.Copy().Options
	require.NoError(t, first.AcquireTemplateThread(context.Background()))

	blocked := make(chan error, 1)
	go func() { blocked <- second.AcquireTemplateThread(context.Background()) }()
	select {
	case err := <-blocked:
		t.Fatalf("a second template started with -c 1: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	first.ReleaseTemplateThread()
	select {
	case err := <-blocked:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("the freed slot was not handed to the waiting engine")
	}

	unset := &Service{opts: &protocols.ExecutorOptions{Options: &types.Options{}}}
	unsetRestore := unset.shareTemplateBudget()
	defer unsetRestore()
	require.NoError(t, unset.opts.Copy().Options.AcquireTemplateThread(context.Background()),
		"an unset -c must not install a budget that refuses every template")
}

// The budget belongs to the run, not to the options the caller handed in: a
// later engine that reuses those options must get its own concurrency back.
func TestAutomaticScanRemovesTheTemplateBudgetWhenDone(t *testing.T) {
	options := &types.Options{TemplateThreads: 1}
	service := &Service{opts: &protocols.ExecutorOptions{Options: options}}

	restore := service.shareTemplateBudget()
	require.NoError(t, options.AcquireTemplateThread(context.Background()))
	options.ReleaseTemplateThread()

	restore()

	// no budget is installed any more, so two acquisitions in a row both succeed
	require.NoError(t, options.AcquireTemplateThread(context.Background()))
	require.NoError(t, options.AcquireTemplateThread(context.Background()))
	options.ReleaseTemplateThread()
	options.ReleaseTemplateThread()
}
