package writer_test

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"github.com/stretchr/testify/require"
	"go.uber.org/multierr"
)

type failingWriter struct {
	output.Writer
	err error
}

func (w *failingWriter) Write(*output.ResultEvent) error { return w.err }

type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCapture) Write(data []byte, _ levels.Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, string(data))
}

func (l *logCapture) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func captureLogger(t *testing.T) *logCapture {
	t.Helper()
	capture := &logCapture{}
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = &gologger.Logger{}
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(capture)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() { gologger.DefaultLogger = previous })
	return capture
}

func writeEvent(t *testing.T, err error, issues reporting.Client) (matched bool, logged string, writeErr error) {
	t.Helper()
	capture := captureLogger(t)
	event := &output.InternalWrappedEvent{
		OperatorsResult: &operators.Result{Matched: true},
		Results:         []*output.ResultEvent{{TemplateID: "t"}},
	}
	matched, writeErr = writer.WriteResult(event, &failingWriter{err: err}, &testutils.MockProgressClient{}, issues)
	return matched, capture.text(), writeErr
}

func writeWith(t *testing.T, err error) (matched bool, logged string, writeErr error) {
	t.Helper()
	return writeEvent(t, err, nil)
}

func writeWithIssues(t *testing.T, issues reporting.Client) (matched bool, logged string, writeErr error) {
	t.Helper()
	return writeEvent(t, nil, issues)
}

func TestWriteResultSuppressionAloneIsNotLogged(t *testing.T) {
	matched, logged, writeErr := writeWith(t, output.ErrHoneypotSuppressed)
	require.True(t, matched)
	require.NoError(t, writeErr)
	require.Empty(t, logged)
}

func TestWriteResultLogsOrdinaryErrorAlongsideSuppression(t *testing.T) {
	combined := multierr.Combine(errors.New("disk full"), output.ErrHoneypotSuppressed)
	_, logged, writeErr := writeWith(t, combined)
	require.Contains(t, logged, "disk full")
	require.NotContains(t, logged, "honeypot")
	require.ErrorContains(t, writeErr, "disk full")
}

func TestWriteResultLogsOrdinaryError(t *testing.T) {
	_, logged, writeErr := writeWith(t, errors.New("disk full"))
	require.Contains(t, logged, "disk full")
	require.ErrorContains(t, writeErr, "disk full")
}

// A result the sink refused is returned to the caller, so the code that knows
// which template and target it belonged to can act on it instead of leaving a
// log line as the only trace.
func TestWriteResultReturnsTheWriteFailure(t *testing.T) {
	_, _, writeErr := writeWith(t, errors.New("no space left on device"))
	require.ErrorContains(t, writeErr, "no space left on device")
}

// The failure is typed so the code that owns a target's progress can tell a lost
// result from a template that failed on the target.
func TestWriteResultTypesTheWriteFailure(t *testing.T) {
	_, _, writeErr := writeWith(t, errors.New("no space left on device"))
	require.True(t, output.IsResultNotPersisted(writeErr))
}

// refusingIssues is a reporting client whose exporter refuses every result, as
// a -jle file on a full disk does.
type refusingIssues struct {
	reporting.Client
	err error
}

func (r *refusingIssues) CreateIssue(*output.ResultEvent) error { return r.err }

// A tracker failure stays the warning it always was: the finding reached the
// output, so there is no lost result to resume for.
func TestWriteResultKeepsATrackerFailureAWarning(t *testing.T) {
	matched, logged, writeErr := writeWithIssues(t, &refusingIssues{err: errors.New("tracker down")})
	require.True(t, matched)
	require.NoError(t, writeErr)
	require.Contains(t, logged, "tracker down")
}

// A result the report exporter refused is lost although the output took it, so
// it is returned typed like an output failure.
func TestWriteResultReturnsTheExporterFailure(t *testing.T) {
	exporterCause := errors.New("no space left on device")
	matched, _, writeErr := writeWithIssues(t, &refusingIssues{
		err: &reporting.ExporterError{Err: exporterCause},
	})
	require.True(t, matched)
	require.ErrorContains(t, writeErr, "no space left on device")
	require.True(t, output.IsResultNotPersisted(writeErr))
	require.ErrorIs(t, writeErr, exporterCause)
	var exporterErr *reporting.ExporterError
	require.ErrorAs(t, writeErr, &exporterErr)
}

// A joined failure that carries both a tracker error and an exporter error is
// still a lost result, and the write error carries the exporter failure.
func TestWriteResultReturnsTheExporterFailureFromAJoinedError(t *testing.T) {
	trackerCause := errors.New("tracker down")
	exporterCause := errors.New("no space left on device")
	joined := multierr.Combine(trackerCause, &reporting.ExporterError{Err: exporterCause})

	matched, logged, writeErr := writeWithIssues(t, &refusingIssues{err: joined})
	require.True(t, matched)
	require.True(t, output.IsResultNotPersisted(writeErr))
	require.ErrorContains(t, writeErr, "no space left on device")
	require.NotContains(t, writeErr.Error(), "tracker down")
	require.ErrorIs(t, writeErr, exporterCause)
	require.Contains(t, logged, "tracker down")
}
