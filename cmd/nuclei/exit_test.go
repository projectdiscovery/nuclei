package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/stretchr/testify/require"
)

// closerFunc stands in for the runner: the test decides what its close reports.
type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// captureExitLog sends the CLI log to a buffer for the test.
func captureExitLog(t *testing.T) *bytes.Buffer {
	t.Helper()

	logged := &bytes.Buffer{}
	previous := options.Logger
	options.Logger = gologger.DefaultLogger
	// the package's TestMain silences the logger; this test reads what it writes
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: logged})
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		options.Logger = previous
	})

	return logged
}

// A scan whose report is incomplete must not exit like one that wrote
// everything: the status is non-zero and every lost file is named on its own
// line.
func TestCloseScanFailsTheExitAndNamesEachLostArtifact(t *testing.T) {
	logged := captureExitLog(t)

	code := closeScan(closerFunc(func() error {
		return errors.New("out/report.jsonl: no space left on device\nout/trace.log: input/output error")
	}))

	require.Equal(t, 1, code, "a scan whose report is incomplete never exits 0")
	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	require.Len(t, lines, 3, "one line for the message, one per lost artifact: %q", logged.String())
	require.Contains(t, lines[1], "out/report.jsonl: no space left on device")
	require.Contains(t, lines[2], "out/trace.log: input/output error")
}

// A scan that finished every artifact exits 0 and says nothing about them.
func TestCloseScanSucceedsWhenEveryArtifactIsFinished(t *testing.T) {
	logged := captureExitLog(t)

	require.Zero(t, closeScan(closerFunc(func() error { return nil })))
	require.Empty(t, logged.String())
}
