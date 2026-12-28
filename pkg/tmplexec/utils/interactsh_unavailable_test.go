package utils

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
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
