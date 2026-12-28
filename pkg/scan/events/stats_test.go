//go:build stats

package events

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The recorder writes where it is told to, not into the directory the scan was
// started from.
func TestStatsRecorderHonoursItsDirectory(t *testing.T) {
	dir := t.TempDir()

	require.NoError(t, InitWithConfig(&ScanConfig{Name: "test"}, dir))
	AddScanEvent(ScanEvent{Target: "example.com", EventType: ScanStarted})
	Close()

	files, err := filepath.Glob(filepath.Join(dir, "nuclei-stats-*", EventsFile))
	require.NoError(t, err)
	require.Len(t, files, 1)

	data, err := os.ReadFile(files[0])
	require.NoError(t, err)
	require.Contains(t, string(data), "example.com")
}

// A stats file that cannot be written is reported, not a panic that ends the
// scan.
func TestStatsRecorderReportsAFileError(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "blocked")
	require.NoError(t, os.WriteFile(blocked, []byte("not a directory"), 0o600))

	require.Error(t, InitWithConfig(&ScanConfig{Name: "test"}, blocked))
}

// A scan that cannot record its stats still scans. A failed initialization
// leaves no worker behind, so the next event is dropped instead of panicking on
// a worker that has no mutex and no encoder.
func TestFailedInitializationLeavesNoWorker(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked")
	require.NoError(t, os.WriteFile(blocked, []byte("x"), 0o600))

	require.Error(t, InitWithConfig(&ScanConfig{Name: "test"}, blocked))
	require.NotPanics(t, func() { AddScanEvent(ScanEvent{}) })
	require.NotPanics(t, func() { _ = Close() })
}

// A failed event write is kept and reported when the worker closes: the scan
// carries on, but it says the events file stopped taking writes rather than
// losing the rest of them silently.
func TestFailedEventWriteIsReportedAtClose(t *testing.T) {
	require.NoError(t, InitWithConfig(&ScanConfig{Name: "test"}, t.TempDir()))
	// a file closed underneath the encoder is what a disk that stopped taking
	// writes looks like to the worker
	require.NoError(t, defaultWorker.file.Close())

	AddScanEvent(ScanEvent{Target: "example.com", EventType: ScanStarted})
	// the encode failure is what the worker keeps. Without this the close of the
	// already-closed file supplies an error of its own below, and the test would
	// pass even if the write error were dropped.
	require.Error(t, defaultWorker.err, "the failed write is kept by the worker")
	kept := defaultWorker.err
	require.ErrorIs(t, Close(), kept, "close reports the write error it kept, not a close error of its own")
}
