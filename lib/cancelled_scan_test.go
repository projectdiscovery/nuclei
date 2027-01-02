package nuclei_test

import (
	"context"
	"path/filepath"
	"testing"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/stretchr/testify/assert"               //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/stretchr/testify/require"              //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
)

// TestCancelledScanAlwaysReportsCancellation covers the contract a cancelled
// scan owes its caller regardless of timing: it reports the cancellation and,
// with a resume file, it writes the progress it had. The scan can finish in the
// same instant the context is cancelled, and the answer used to depend on which
// of the two the engine observed first.
func TestCancelledScanAlwaysReportsCancellation(t *testing.T) { //nolint:paralleltest // shared DefaultConfig
	t.Run("cancelled before the scan starts", func(t *testing.T) {
		// The resume file's directory does not exist yet, so the file can only
		// be there if the scan saved it.
		resumeFile := filepath.Join(t.TempDir(), "state", "saved.cfg")

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		engine, err := nuclei.NewNucleiEngineCtx(context.Background(),
			nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{writeSDKResumeTemplate(t)}}), //nolint:exhaustruct,exhaustruct_v5 // only Templates
			nuclei.WithResumeFile(resumeFile),
			nuclei.DisableUpdateCheck(),
		)
		require.NoError(t, err)
		t.Cleanup(engine.Close)

		engine.LoadTargets([]string{"http://127.0.0.1:1"}, false)

		require.ErrorIs(t, engine.ExecuteCallbackWithCtx(ctx), context.Canceled)
		assert.FileExists(t, resumeFile, "a cancelled scan must save the progress it had")
	})

	t.Run("cancelled while a request is in flight", func(t *testing.T) {
		target, arrived, _ := startHoldingServer(t, 1)
		resumeFile := filepath.Join(t.TempDir(), "state", "saved.cfg")

		require.ErrorIs(t, scanUntilCancelled(t, resumeFile, target, arrived), context.Canceled)
		assert.FileExists(t, resumeFile, "a cancelled scan must save the progress it had")
	})
}
