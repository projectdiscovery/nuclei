//go:build unix

package jsonl

import (
	stderrors "errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// A pipe behind "-jsonl /dev/stdout" has no offset to write at, so the lines
// go out in order instead.
func TestPipeReportPathIsWrittenInOrder(t *testing.T) {
	path := fifoReportPath(t)
	readEnd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readEnd.Close() })

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))
	require.NoError(t, exporter.Export(reportEvent(2, "second")))
	require.False(t, exporter.seekable, "a pipe cannot be written at an offset")
	require.NoError(t, exporter.Close())

	data := drainPipe(t, readEnd)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	require.Len(t, lines, 2)
	for _, line := range lines {
		var row output.ResultEvent
		require.NoErrorf(t, json.Unmarshal([]byte(line), &row), "every line must parse: %s", line)
	}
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

// drainPipe reads what the exporter wrote until the pipe ends, and fails
// instead of hanging when it never does.
func drainPipe(t *testing.T, readEnd *os.File) []byte {
	t.Helper()
	var got []byte
	deadline := time.Now().Add(5 * time.Second)
	buf := make([]byte, 4096)
	for time.Now().Before(deadline) {
		n, err := readEnd.Read(buf)
		got = append(got, buf[:n]...)
		if err == io.EOF {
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
