package output

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// aFailingWriter refuses every write, the way a full disk or a pipe whose reader
// is gone does.
type aFailingWriter struct{ err error }

func (w aFailingWriter) Write([]byte) (int, error) { return 0, w.err }
func (w aFailingWriter) Close() error              { return nil }

func newWriteFailureTestEvent() *ResultEvent {
	return &ResultEvent{
		TemplateID: "test-template",
		Type:       "http",
		Host:       "example.com",
		Matched:    "https://example.com/",
		Info:       model.Info{Name: "test-template"},
	}
}

// A result the output file will not take comes back to the caller as an error,
// which is what lets the caller count it: the writer does not count it too, or
// the same lost result would be reported twice.
func TestAFailedOutputFileWriteComesBackToTheCaller(t *testing.T) {
	ResetWriteFailures()
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	writer.DisableStdout = true
	writer.outputFile = aFailingWriter{err: errors.New("no space left on device")}

	require.Error(t, writer.Write(newWriteFailureTestEvent()))
	require.Zero(t, WriteFailureCount(), "the caller counts it, not the writer")

	// a caller that drops the error loses the result in silence, which is what
	// the scan counts instead
	NoteWriteFailure(errors.New("no space left on device"))
	require.EqualValues(t, 1, WriteFailureCount())
}

// A stdout whose reader is gone takes no more results, and nothing on the write
// path returns that error, so the writer counts it.
func TestAFailedStdoutWriteIsReported(t *testing.T) {
	ResetWriteFailures()
	closed, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	require.NoError(t, closed.Close())
	previous := os.Stdout
	os.Stdout = closed
	t.Cleanup(func() { os.Stdout = previous })

	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	require.NoError(t, writer.Write(newWriteFailureTestEvent()), "a stdout that takes nothing is not the result's own failure")

	require.EqualValues(t, 2, WriteFailureCount(), "the result and the newline after it are two writes")
	require.Contains(t, WriteFailureCause(), "could not write to stdout")
}

// A trace or error file that stops taking data is the same loss: the traffic the
// user asked to keep is not kept.
func TestAFailedTraceFileWriteIsReported(t *testing.T) {
	ResetWriteFailures()
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	writer.traceFile = aFailingWriter{err: errors.New("no space left on device")}

	writer.Request("template.yaml", "https://example.com", "http", nil)

	require.EqualValues(t, 1, WriteFailureCount())
	require.Contains(t, WriteFailureCause(), "could not write to the trace file")
}

// The error file is the same loss as the trace file: the failures the user asked
// to keep are not kept.
func TestAFailedErrorFileWriteIsReported(t *testing.T) {
	ResetWriteFailures()
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	writer.errorFile = aFailingWriter{err: errors.New("no space left on device")}

	writer.Request("template.yaml", "https://example.com", "http", errors.New("connection refused"))

	require.EqualValues(t, 1, WriteFailureCount())
	require.Contains(t, WriteFailureCause(), "could not write to the error file")
}

// A stored response that could not be opened or written is output the user
// asked to keep and did not get.
func TestAFailedStoreResponseWriteIsReported(t *testing.T) {
	ResetWriteFailures()
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	writer := &StandardWriter{storeResponse: true, storeResponseDir: blocker}

	writer.WriteStoreDebugData("example.com", "template-id", "http", "response")

	require.EqualValues(t, 1, WriteFailureCount())
	require.Contains(t, WriteFailureCause(), "could not write stored response")
}

func TestResetWriteFailuresClearsTheReport(t *testing.T) {
	ResetWriteFailures()
	NoteWriteFailure(errors.New("first failure"))
	NoteWriteFailure(errors.New("second failure"))
	require.EqualValues(t, 2, WriteFailureCount())
	require.Equal(t, "first failure", WriteFailureCause(), "the first cause is the one that explains the rest")

	ResetWriteFailures()
	require.EqualValues(t, 0, WriteFailureCount())
	require.Empty(t, WriteFailureCause())
}
