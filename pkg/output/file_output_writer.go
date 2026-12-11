package output

import (
	"os"
	"sync"
)

// fileWriter is a concurrent file based output writer.
type fileWriter struct {
	file *os.File
	mu   sync.Mutex
}

// NewFileOutputWriter creates a new buffered writer for a file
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
	if resume && endsMidLine(file) {
		// A previous run that was cut off leaves a partial record, which this
		// run's first result must not extend: it would be unreadable in a JSONL
		// file. The plan's done log starts a new line the same way.
		if _, err := output.Write([]byte("\n")); err != nil {
			_ = output.Close()
			return nil, err
		}
	}
	return &fileWriter{file: output}, nil
}

// endsMidLine reports whether the file exists, is not empty and does not end
// with a newline, which is what an interrupted write leaves behind.
func endsMidLine(file string) bool {
	info, err := os.Stat(file)
	if err != nil || info.Size() == 0 {
		return false
	}
	input, err := os.Open(file)
	if err != nil {
		return false
	}
	defer func() { _ = input.Close() }()
	last := make([]byte, 1)
	if _, err := input.ReadAt(last, info.Size()-1); err != nil {
		return false
	}
	return last[0] != '\n'
}

// WriteString writes an output to the underlying file
func (w *fileWriter) Write(data []byte) (int, error) {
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

// Close closes the underlying writer flushing everything to disk
func (w *fileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	//nolint:errcheck // we don't care whether sync failed or succeeded.
	w.file.Sync()
	return w.file.Close()
}
