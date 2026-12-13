package output

import (
	"bufio"
	"os"
	"sync"

	"go.uber.org/multierr"
)

// fileOutputBufferSize is the size of the buffer a file sink writes through.
// One result is one short record, so buffering turns one write syscall per
// result into one per buffer. The buffer is flushed on Close and on Flush, so
// a caller that finishes a scan never loses the tail of it.
const fileOutputBufferSize = 64 * 1024

// fileWriter is a concurrent file based output writer.
//
// It writes the bytes it is given and nothing else: the record separator is
// the caller's, so a JSON line, a trace line and a screen line all end the way
// their writer wrote them. It used to append a newline of its own, which made
// the separator depend on which sink a record went to.
type fileWriter struct {
	file   *os.File
	buf    *bufio.Writer
	mu     sync.Mutex
	closed bool
}

// newFileOutputWriter creates a new buffered writer for a file
func newFileOutputWriter(file string, resume bool) (*fileWriter, error) {
	var output *os.File
	var err error
	if resume {
		output, err = os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	} else {
		output, err = os.Create(file)
	}
	if err != nil {
		return nil, err
	}
	return &fileWriter{
		file: output,
		buf:  bufio.NewWriterSize(output, fileOutputBufferSize),
	}, nil
}

// Write writes data to the file. It reports the number of bytes accepted into
// the buffer, as io.Writer requires, and the error that stopped it.
func (w *fileWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	return w.buf.Write(data)
}

// Flush writes the buffered bytes to the file. A caller that wants a record on
// disk before Close can call it, and the scan flushes its sinks before it
// reports how it ended.
func (w *fileWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return os.ErrClosed
	}
	return w.buf.Flush()
}

// Close flushes the buffer, syncs the file and closes it, returning the first
// error. A close that silently dropped buffered records or failed to sync them
// would report a scan as complete over an incomplete file.
func (w *fileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true

	flushErr := w.buf.Flush()
	syncErr := w.file.Sync()
	closeErr := w.file.Close()
	return multierr.Combine(flushErr, syncErr, closeErr)
}
