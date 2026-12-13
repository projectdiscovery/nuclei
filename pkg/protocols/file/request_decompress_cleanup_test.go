package file

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestCloseAndRemoveTempFileReportsFailure covers the cleanup of the temporary copy
// of a decompressed stream. It reports what went wrong instead of panicking: the copy
// is scratch, and the panic used to run in the goroutine of a request, which takes
// the whole scan down over a failed unlink.
//
//nolint:paralleltest // the subtests share nothing but the package's global options
func TestCloseAndRemoveTempFileReportsFailure(t *testing.T) {
	t.Run("already closed", func(t *testing.T) {
		file, err := os.CreateTemp(t.TempDir(), "closed-*")
		require.NoError(t, err)
		require.NoError(t, file.Close())

		require.Error(t, closeAndRemoveTempFile(file), "a second close should be reported")
	})

	t.Run("already removed", func(t *testing.T) {
		file, err := os.CreateTemp(t.TempDir(), "removed-*")
		require.NoError(t, err)
		// Windows refuses to remove a file that is still open, so the file is closed
		// before it is removed: both calls in closeAndRemoveTempFile then fail.
		require.NoError(t, file.Close())
		require.NoError(t, os.Remove(file.Name()))

		require.Error(t, closeAndRemoveTempFile(file), "removing a file that is gone should be reported")
	})
}

// TestDecompressCleanupFailureDoesNotStopTheScan forces the removal of the temporary
// copy to fail and asserts the scan still returns: the temporary directory is made
// read-only once the copy exists, so the deferred remove cannot succeed.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestDecompressCleanupFailureDoesNotStopTheScan(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)
	t.Cleanup(func() { _ = os.Chmod(tempDir, 0o700) })

	inputDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inputDir, "config.yaml.gz"), gzipFile(t, []byte("TEST\r\n1.1.1.1\r\n")), 0o600))

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "file-cleanup",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	request := &Request{
		ID:      "file-cleanup",
		MaxSize: "1Gb",
		Archive: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"1.1.1.1"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	// The copy exists by the time a match is reported, and the remove runs after the
	// last one, so making the directory read-only here is what makes it fail.
	matched := false
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), inputDir), nil, nil,
		func(*output.InternalWrappedEvent) {
			matched = true
			require.NoError(t, os.Chmod(tempDir, 0o500))
		})

	require.NoError(t, err, "a failed cleanup must not fail the scan")
	require.True(t, matched, "the fixture did not reach the cleanup, so it proves nothing")
}
