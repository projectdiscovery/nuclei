package writer_test

import (
	"errors"
	"fmt"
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

func writeWith(t *testing.T, err error) (matched bool, logged string, writeErr error) {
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
	return matched, capture.text(), writeErr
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

// A wrapper around a join still carries what the join carried, so a timed-out
// execution that also lost a record is not write-only: the caller must run the
// template again rather than settle the target on a lost record.
func TestOnlyWriteFailuresWalksWrappersAndEveryBranch(t *testing.T) {
	writeFailure := &writer.WriteFailure{Err: errors.New("no space left on device")}
	executionFailure := errors.New("context deadline exceeded")

	require.True(t, writer.OnlyWriteFailures(writeFailure))
	require.True(t, writer.OnlyWriteFailures(fmt.Errorf("context: %w", writeFailure)))
	require.True(t, writer.OnlyWriteFailures(errors.Join(writeFailure, &writer.WriteFailure{Err: errors.New("closed pipe")})))

	require.False(t, writer.OnlyWriteFailures(executionFailure))
	require.False(t, writer.OnlyWriteFailures(errors.Join(executionFailure, writeFailure)))
	require.False(t, writer.OnlyWriteFailures(fmt.Errorf("context: %w", errors.Join(executionFailure, writeFailure))))
	require.True(t, writer.OnlyWriteFailures(fmt.Errorf("wrapped twice: %w", fmt.Errorf("context: %w", writeFailure))))
}
