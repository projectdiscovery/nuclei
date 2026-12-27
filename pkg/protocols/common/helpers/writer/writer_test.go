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

func writeWith(t *testing.T, err error) (matched bool, writeErr error, logged string) {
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
	matched, writeErr = writer.WriteResult(event, &failingWriter{err: err}, &testutils.MockProgressClient{}, nil)
	return matched, writeErr, capture.text()
}

func TestWriteResultSuppressionAloneIsNotLogged(t *testing.T) {
	matched, writeErr, logged := writeWith(t, output.ErrHoneypotSuppressed)
	require.True(t, matched)
	require.NoError(t, writeErr)
	require.Empty(t, logged)
}

func TestWriteResultLogsOrdinaryErrorAlongsideSuppression(t *testing.T) {
	combined := multierr.Combine(errors.New("disk full"), output.ErrHoneypotSuppressed)
	_, writeErr, logged := writeWith(t, combined)
	require.Contains(t, logged, "disk full")
	require.NotContains(t, logged, "honeypot")
	require.ErrorContains(t, writeErr, "disk full")
}

func TestWriteResultLogsOrdinaryError(t *testing.T) {
	_, writeErr, logged := writeWith(t, errors.New("disk full"))
	require.Contains(t, logged, "disk full")
	require.ErrorContains(t, writeErr, "disk full")
}

// A result the sink refused is returned to the caller, so the code that knows
// which template and target it belonged to can act on it instead of leaving a
// log line as the only trace.
func TestWriteResultReturnsTheWriteFailure(t *testing.T) {
	_, writeErr, _ := writeWith(t, errors.New("no space left on device"))
	require.ErrorContains(t, writeErr, "no space left on device")
}
