//go:build unix

package jsonexporter

import (
	"bytes"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// A pipe behind "-je /dev/stdout" cannot have its closing bracket overwritten,
// so the array is written in order and closed at Close.
func TestPipeReportPathIsWrittenInOrder(t *testing.T) {
	path := fifoReportPath(t)
	// Hold a reader open for the whole test, so neither the writability check
	// nor the exporter blocks opening the other end.
	readEnd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readEnd.Close() })

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))
	require.NoError(t, exporter.Export(reportEvent(2, "second")))
	require.False(t, exporter.seekable, "a pipe cannot be written at an offset")
	require.NoError(t, exporter.Close())

	data := drainPipe(t, readEnd, closeReport)
	var rows []output.ResultEvent
	require.NoErrorf(t, json.Unmarshal(data, &rows), "the closed array must parse: %s", string(data))
	require.Len(t, rows, 2)
	require.Equal(t, "host-1.example.com", rows[0].Host)
	require.Equal(t, "host-2.example.com", rows[1].Host)
}

// fifoReportPath returns the path of a named pipe, which is the one target a
// test can hand the exporter that cannot be written at an offset. The file is
// built for unix only, where named pipes exist.
func fifoReportPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.fifo")
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	return path
}

// drainPipe reads what the exporter wrote until the pipe ends or the last
// marker arrives, and fails instead of hanging when neither happens.
func drainPipe(t *testing.T, readEnd *os.File, last string) []byte {
	t.Helper()
	var got []byte
	deadline := time.Now().Add(5 * time.Second)
	buf := make([]byte, 4096)
	for time.Now().Before(deadline) {
		n, err := readEnd.Read(buf)
		got = append(got, buf[:n]...)
		if err == io.EOF || (last != "" && bytes.HasSuffix(got, []byte(last))) {
			return got
		}
		if err != nil && !stderrors.Is(err, syscall.EAGAIN) {
			t.Fatalf("reading the pipe: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("the report never reached the pipe: %q", string(got))
	return nil
}

func TestPipeReportClosesAfterRecoveredOpenFailure(t *testing.T) {
	path := fifoReportPath(t)
	readEnd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readEnd.Close() })
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)

	dir := filepath.Dir(path)
	moved := filepath.Join(t.TempDir(), "moved")
	require.NoError(t, os.Rename(dir, moved))
	require.ErrorContains(t, exporter.Export(reportEvent(1, "lost")), "failed to create JSON report")
	require.NoError(t, os.Rename(moved, dir))

	require.NoError(t, exporter.Export(reportEvent(2, "saved")))
	require.ErrorContains(t, exporter.Close(), "failed to create JSON report")
	var rows []output.ResultEvent
	require.NoError(t, json.Unmarshal(drainPipe(t, readEnd, closeReport), &rows))
	require.Len(t, rows, 1)
	require.Equal(t, "host-2.example.com", rows[0].Host)
}

// A reader that goes away makes the next write return EPIPE without writing
// anything. That leaves the array appendable, so a new reader gets the next
// result and Close still writes the closing bracket.
func TestPipeReportKeepsWritingAfterZeroByteFailure(t *testing.T) {
	path := fifoReportPath(t)
	readEnd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))

	// Consume the first result before the reader leaves, since a pipe drops
	// unread data when its last reader closes.
	buf := make([]byte, 4096)
	n, err := readEnd.Read(buf)
	require.NoError(t, err)
	first := buf[:n]
	require.NoError(t, readEnd.Close())

	require.ErrorContains(t, exporter.Export(reportEvent(2, "lost")), "failed to append to JSON report")

	// A new reader attaches before the next result arrives.
	readEnd, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readEnd.Close() })

	require.NoError(t, exporter.Export(reportEvent(3, "third")),
		"a write that put nothing on the pipe leaves the array appendable")
	require.ErrorContains(t, exporter.Close(), "failed to append to JSON report",
		"the result that never reached the pipe is still reported at Close")

	data := append(first, drainPipe(t, readEnd, closeReport)...)
	var rows []output.ResultEvent
	require.NoErrorf(t, json.Unmarshal(data, &rows), "the closed array must parse: %s", string(data))
	require.Len(t, rows, 2)
	require.Equal(t, "host-1.example.com", rows[0].Host)
	require.Equal(t, "host-3.example.com", rows[1].Host)
}

// A write of the opening bracket that puts nothing on the pipe leaves the
// target empty, so a later result can open it again instead of being refused.
func TestPipeReportRetriesOpenAfterZeroByteFailure(t *testing.T) {
	readEnd, writeEnd, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = writeEnd.Close() })
	require.NoError(t, readEnd.Close())

	exporter, err := New(&Options{File: fmt.Sprintf("/dev/fd/%d", writeEnd.Fd())})
	require.NoError(t, err)
	require.ErrorContains(t, exporter.Export(reportEvent(1, "lost")), "failed to create JSON report")
	require.Nil(t, exporter.broken, "a zero-byte open failure leaves nothing on the target to repair")
	require.Nil(t, exporter.file)
	_ = exporter.Close()
}
