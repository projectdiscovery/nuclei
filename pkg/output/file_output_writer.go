package output

import (
	"os"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
)

// fileWriter writes the scan output file through the sink, which owns the
// permission of the file, the visibility of what is written, and the first
// error it hit.
type fileWriter struct {
	sink *sink.Sink
}

// newFileOutputWriter creates the writer for the -o output file. The file is
// written as the scan goes, so results can be followed while it runs; a resume
// appends to what the previous run wrote instead of starting it again.
func newFileOutputWriter(file string, resume bool) (*fileWriter, error) {
	mode := sink.Stream
	if resume {
		mode = sink.Append
	}
	writer, err := sink.Open(sink.Options{
		Path: file,
		Mode: mode,
		Logf: func(format string, args ...any) { gologger.Warning().Msgf(format, args...) },
	})
	if err != nil {
		return nil, err
	}

	return &fileWriter{sink: writer}, nil
}

// Write writes one record: the data and its newline go out in a single write,
// so a record is never torn in half by a run that stops in the middle.
func (w *fileWriter) Write(data []byte) (int, error) {
	if err := w.sink.WriteLine(data); err != nil {
		return 0, err
	}

	return len(data) + 1, nil
}

// Close commits the file and returns the first error the sink hit, which the
// caller reports once at exit.
func (w *fileWriter) Close() error {
	return w.sink.Close()
}

// logWriter is a concurrent file based writer for the trace and error logs,
// which are followed while a scan runs, so they are written as they come.
type logWriter struct {
	file *os.File
	mu   sync.Mutex
}

// newLogWriter creates a new writer for a log file.
func newLogWriter(file string, resume bool) (*logWriter, error) {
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

	return &logWriter{file: output}, nil
}

// Write writes a line to the log.
func (w *logWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.file.Write(data); err != nil {
		return 0, err
	}
	if _, err := w.file.Write([]byte("\n")); err != nil {
		return 0, err
	}

	return len(data) + 1, nil
}

// Close closes the log file.
func (w *logWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	//nolint:errcheck // the log is a diagnostic; a failed sync is not reported.
	w.file.Sync()

	return w.file.Close()
}
