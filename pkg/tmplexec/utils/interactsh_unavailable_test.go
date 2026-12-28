package utils

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

// interactshStatKey carries the description the summary prints; the templates
// package registers it at init, which this package cannot import.
const interactshStatKey = "interactsh-unavailable-requests"

func newInteractshTestContext() *scan.ScanContext {
	return scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "127.0.0.1"))
}

// interactshUnavailableError builds the error a request carries when the client
// could not be created: the sentinel and the cause of the failure, wrapped the
// way the request builder wraps it.
func interactshUnavailableError() error {
	cause := errkit.Wrap(interactsh.ErrInteractshClientNotInitialized, "could not register to servers; could not create client")
	return fmt.Errorf("could not evaluate helper expressions: %w", cause)
}

// TestLogRequestErrorCountsATemplateWithoutAnInteractshClient covers the count:
// a request that could not get an interaction URL never left, so its template
// ran less than it was asked to. Without the count a scan against an
// unreachable OAST server reads as "no results found". A template counts once,
// however many of its requests fail, because one failed block can stand for
// several paths.
func TestLogRequestErrorCountsATemplateWithoutAnInteractshClient(t *testing.T) {
	stats.NewEntry(interactshStatKey, "Found %d template[s] that could not run without an interactsh client")
	ResetInteractshUnavailable()

	ctx := newInteractshTestContext()
	LogRequestError(ctx, "oast-template", interactshUnavailableError())
	LogRequestError(ctx, "oast-template", interactshUnavailableError())

	require.Equal(t, int64(1), stats.GetValue(interactshStatKey),
		"a template that could not run without an interactsh client has to be counted once")

	LogRequestError(ctx, "another-oast-template", interactshUnavailableError())

	require.Equal(t, int64(2), stats.GetValue(interactshStatKey),
		"a second template that could not run has to be counted too")
}

// TestLogRequestErrorIgnoresOtherErrors keeps the count meaning what it says: an
// unrelated request error is not a template that could not run for want of an
// interaction URL.
func TestLogRequestErrorIgnoresOtherErrors(t *testing.T) {
	stats.NewEntry(interactshStatKey, "Found %d template[s] that could not run without an interactsh client")
	ResetInteractshUnavailable()

	LogRequestError(newInteractshTestContext(), "plain-template", fmt.Errorf("connection refused"))

	require.Equal(t, int64(0), stats.GetValue(interactshStatKey),
		"an error that is not the missing interactsh client must not be counted")
}

// TestNoteInteractshUnavailableKeepsTheFullestCause covers what the scan prints
// once at its end: the first failure can carry less than a later one, so the
// report keeps the longest message rather than the first.
func TestNoteInteractshUnavailableKeepsTheFullestCause(t *testing.T) {
	stats.NewEntry(interactshStatKey, "Found %d template[s] that could not run without an interactsh client")
	ResetInteractshUnavailable()

	ctx := newInteractshTestContext()
	LogRequestError(ctx, "oast-template", fmt.Errorf("could not evaluate helper expressions: %w", interactsh.ErrInteractshClientNotInitialized))
	short := InteractshUnavailableCause()
	require.NotEmpty(t, short)

	LogRequestError(ctx, "oast-template", interactshUnavailableError())
	require.Greater(t, len(InteractshUnavailableCause()), len(short),
		"a later error that carries more has to replace the shorter one")

	LogRequestError(ctx, "oast-template", fmt.Errorf("could not evaluate helper expressions: %w", interactsh.ErrInteractshClientNotInitialized))
	require.Greater(t, len(InteractshUnavailableCause()), len(short),
		"a later error that carries less must not replace the fuller one")
}

// TestResetInteractshUnavailableClearsTheReport covers the scan boundary: the
// count lives in the process-wide stats store, so a scan that starts after a
// failing one has to report its own failures and nothing else.
func TestResetInteractshUnavailableClearsTheReport(t *testing.T) {
	stats.NewEntry(interactshStatKey, "Found %d template[s] that could not run without an interactsh client")
	ResetInteractshUnavailable()

	ctx := newInteractshTestContext()
	LogRequestError(ctx, "oast-template", interactshUnavailableError())
	require.Equal(t, int64(1), stats.GetValue(interactshStatKey))

	ResetInteractshUnavailable()
	require.Equal(t, int64(0), stats.GetValue(interactshStatKey),
		"a new scan must not inherit the previous scan's failures")

	// the same template counts again in the new scan: the report is per scan
	LogRequestError(ctx, "oast-template", interactshUnavailableError())
	require.Equal(t, int64(1), stats.GetValue(interactshStatKey))
}

// TestNoteInteractshUnavailableKeepsTheFullestCauseUnderConcurrency covers the
// compare-and-replace: two failures that both read an empty cause must not let
// the shorter message overwrite the longer one.
func TestNoteInteractshUnavailableKeepsTheFullestCauseUnderConcurrency(t *testing.T) {
	stats.NewEntry(interactshStatKey, "Found %d template[s] that could not run without an interactsh client")

	full := interactshUnavailableError()
	bare := fmt.Errorf("could not evaluate helper expressions: %w", interactsh.ErrInteractshClientNotInitialized)
	require.Greater(t, len(full.Error()), len(bare.Error()), "the fixture needs a fuller and a shorter message")

	for i := 0; i < 200; i++ {
		ResetInteractshUnavailable()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			NoteInteractshUnavailable("fuller", full)
		}()
		go func() {
			defer wg.Done()
			NoteInteractshUnavailable("shorter", bare)
		}()
		wg.Wait()

		require.Equal(t, full.Error(), InteractshUnavailableCause(),
			"run %d kept the shorter message", i+1)
	}
}

// TestRunnerDoesNotCountWhenInteractshIsDisabled: with -ni every request that
// needs an interaction URL fails the same way, but the user turned interactsh
// off, so neither the count nor the cause is recorded and the summary does not
// tell them to check -iserver.
//
//nolint:paralleltest // the logger and the stats are process global
func TestRunnerDoesNotCountWhenInteractshIsDisabled(t *testing.T) {
	_ = captureLogs(t)

	err := interactshUnavailableError()

	for _, disabled := range []bool{true, false} {
		stats.NewEntry(interactshStatKey, "Found %d template[s] that could not run without an interactsh client")
		ResetInteractshUnavailable()

		req := &fakeRequest{protocolType: templateTypes.HTTPProtocol, err: err}
		runner := newTestRunner(t, true, req)
		runner.options.Options.NoInteractsh = disabled

		ctx := newInteractshTestContext()
		require.ErrorIs(t, runner.Run(ctx, req, output.InternalEvent{}, func(*output.InternalWrappedEvent) {}), err)
		require.ErrorIs(t, ctx.GenerateErrorMessage(), err, "the request error is still logged on the scan")

		want := int64(1)
		if disabled {
			want = 0
		}
		require.Equal(t, want, stats.GetValue(interactshStatKey), "NoInteractsh=%v", disabled)
		require.Equal(t, disabled, InteractshUnavailableCause() == "",
			"the cause is recorded only when interactsh was not turned off, NoInteractsh=%v", disabled)
	}
}
