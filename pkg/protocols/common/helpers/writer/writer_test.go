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

func writeWith(t *testing.T, err error) (matched bool, logged string) {
	t.Helper()
	capture := &logCapture{}
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = &gologger.Logger{}
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(capture)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() { gologger.DefaultLogger = previous })

	event := &output.InternalWrappedEvent{
		OperatorsResult: &operators.Result{Matched: true},
		Results:         []*output.ResultEvent{{TemplateID: "t"}},
	}
	matched = writer.WriteResult(event, &failingWriter{err: err}, &testutils.MockProgressClient{}, nil)
	return matched, capture.text()
}

func TestWriteResultSuppressionAloneIsNotLogged(t *testing.T) {
	matched, logged := writeWith(t, output.ErrHoneypotSuppressed)
	require.True(t, matched)
	require.Empty(t, logged)
}

func TestWriteResultLogsOrdinaryErrorAlongsideSuppression(t *testing.T) {
	combined := multierr.Combine(errors.New("disk full"), output.ErrHoneypotSuppressed)
	_, logged := writeWith(t, combined)
	require.Contains(t, logged, "disk full")
	require.NotContains(t, logged, "honeypot")
}

func TestWriteResultLogsOrdinaryError(t *testing.T) {
	_, logged := writeWith(t, errors.New("disk full"))
	require.Contains(t, logged, "disk full")
}

// A result the output would not take is warned about per event; the scan counts
// it too, so a run whose output stopped taking data does not end looking clean.
func TestWriteResultCountsAWriteThatFailed(t *testing.T) {
	event := &output.InternalWrappedEvent{
		OperatorsResult: &operators.Result{Matched: true},
		Results:         []*output.ResultEvent{{TemplateID: "t"}},
	}

	output.ResetWriteFailures()
	writer.WriteResult(event, &failingWriter{err: errors.New("no space left on device")}, &testutils.MockProgressClient{}, nil)
	require.EqualValues(t, 1, output.WriteFailureCount(), "a result the output refused has to be counted")
	require.Contains(t, output.WriteFailureCause(), "no space left on device")

	// a suppressed honeypot result is what the user asked for, not a failure
	output.ResetWriteFailures()
	writer.WriteResult(event, &failingWriter{err: output.ErrHoneypotSuppressed}, &testutils.MockProgressClient{}, nil)
	require.Zero(t, output.WriteFailureCount(), "a suppression is not a write failure")
}
