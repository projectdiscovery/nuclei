package output

import (
	"os"
	"sync"

	"go.uber.org/multierr"
)

// fileWriter is a concurrent file based output writer.
//
// It writes the bytes it is given and nothing else: the record separator is
// the caller's, so a JSON line, a trace line and a screen line all end the way
// their writer wrote them. It used to append a newline of its own, which made
// the separator depend on which sink a record went to.
type fileWriter struct {
	file   *os.File
	mu     sync.Mutex
	closed bool
}

// newFileOutputWriter opens the file a scan writes its results to. The sink
// holds no buffer of its own: Write goes straight to the file, and Flush syncs
// what the operating system holds.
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
	return &fileWriter{file: output}, nil
}

// Write writes data to the file as it is given. It reports the number of bytes
// written, as io.Writer requires, and the error that stopped it.
//
// The file is written unbuffered on purpose: a scan's -o file is read while the
// scan runs, and a buffer would hold back the results of a small or slow scan
// until it ended. The cost is one write syscall per record, which measured
// against a buffered sink at about 0.4 microseconds per result.
func (w *fileWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	return w.file.Write(data)
}

// Flush writes what the operating system still holds for the file. The sink
// has no buffer of its own, but a sync here is what lets the scan's final flush
// report a write that reached the page cache and not the disk, instead of
// leaving that error to Close, which runs after the scan has reported success.
func (w *fileWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		// Close already synced the file and recorded its own error, and a scan
		// that is interrupted closes the runner before it flushes. Reporting a
		// closed sink here would turn every Ctrl-C with -o into a failed scan.
		return nil
	}
	return w.sync()
}

// sync flushes the file to disk when it is a regular file. A device or a pipe,
// such as -o /dev/null or a named pipe, has nothing to sync and reports EINVAL,
// which is not a failed scan.
func (w *fileWriter) sync() error {
	if info, err := w.file.Stat(); err == nil && !info.Mode().IsRegular() {
		return nil
	}
	return w.file.Sync()
}

// Close syncs the file and closes it, returning the errors of both. A sync
// error at close means records may not be on disk although every write
// succeeded, which would report a scan as complete over an incomplete file.
func (w *fileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true

	syncErr := w.sync()
	closeErr := w.file.Close()
	return multierr.Combine(syncErr, closeErr)
}
