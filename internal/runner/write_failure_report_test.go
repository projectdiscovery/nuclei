package runner

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

type writeFailureLogWriter struct {
	messages []string
}

func (w *writeFailureLogWriter) Write(data []byte, _ levels.Level) {
	w.messages = append(w.messages, string(data))
}

func newWriteFailureTestLogger(writer *writeFailureLogWriter, maxLevel levels.Level) *gologger.Logger {
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(true))
	logger.SetWriter(writer)
	logger.SetMaxLevel(maxLevel)
	return logger
}

func TestReportWriteFailuresUsesRunnerLogger(t *testing.T) {
	output.ResetWriteFailures()
	t.Cleanup(output.ResetWriteFailures)
	output.NoteWriteFailure(errors.New("no space left on device"))

	writer := &writeFailureLogWriter{}
	r := &Runner{
		options: &types.Options{},
		Logger:  newWriteFailureTestLogger(writer, levels.LevelError),
	}
	r.reportWriteFailures()

	require.Len(t, writer.messages, 1)
	require.Contains(t, writer.messages[0], "1 write[s] could not be made")
	require.Contains(t, writer.messages[0], "no space left on device")
}

func TestReportWriteFailuresIsVisibleUnderSilent(t *testing.T) {
	output.ResetWriteFailures()
	t.Cleanup(output.ResetWriteFailures)
	output.NoteWriteFailure(errors.New("no space left on device"))

	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	require.NoError(t, err)
	previous := os.Stderr
	os.Stderr = stderr
	t.Cleanup(func() { os.Stderr = previous })

	writer := &writeFailureLogWriter{}
	r := &Runner{
		options: &types.Options{Silent: true},
		Logger:  newWriteFailureTestLogger(writer, levels.LevelSilent),
	}
	r.reportWriteFailures()

	os.Stderr = previous
	require.NoError(t, stderr.Close())

	data, err := os.ReadFile(stderr.Name())
	require.NoError(t, err)
	require.Empty(t, writer.messages, "the silent logger drops error lines")
	require.Contains(t, string(data), "[WRN] 1 write[s] could not be made")
	require.Contains(t, string(data), "no space left on device")
}

func TestReplayReportsWriteFailures(t *testing.T) {
	output.ResetWriteFailures()
	t.Cleanup(output.ResetWriteFailures)
	output.NoteWriteFailure(errors.New("no space left on device"))

	corpus := filepath.Join(t.TempDir(), "events.jsonl")
	require.NoError(t, os.WriteFile(corpus, nil, 0o600))

	writer := &writeFailureLogWriter{}
	logger := newWriteFailureTestLogger(writer, levels.LevelError)
	options := &types.Options{ReplayFile: corpus, Logger: logger}
	out, err := output.NewStandardWriter(options)
	require.NoError(t, err)
	t.Cleanup(out.Close)

	r := &Runner{options: options, Logger: logger, output: out}
	require.NoError(t, r.replay(&loader.Store{}))

	require.Len(t, writer.messages, 1)
	require.Contains(t, writer.messages[0], "1 write[s] could not be made")
	require.Contains(t, writer.messages[0], "no space left on device")
}
