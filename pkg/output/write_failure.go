package output

import "sync"

// A write the scan could not make is not a failed request, so nothing on the
// request path can report it. It is counted while the scan runs and reported
// once at its end instead: an output file that stops taking data, a trace or
// error file that fills a disk, or a stdout whose reader is gone must not leave
// a scan that looks clean.
var writeFailures struct {
	mu    sync.Mutex
	count int64
	cause string
}

// NoteWriteFailure records that a write could not be made. The cause kept is the
// first one, because it is the one that explains the rest.
func NoteWriteFailure(err error) {
	if err == nil {
		return
	}
	writeFailures.mu.Lock()
	defer writeFailures.mu.Unlock()
	writeFailures.count++
	if writeFailures.cause == "" {
		writeFailures.cause = err.Error()
	}
}

// WriteFailureCount returns how many writes the scan could not make.
func WriteFailureCount() int64 {
	writeFailures.mu.Lock()
	defer writeFailures.mu.Unlock()
	return writeFailures.count
}

// WriteFailureCause returns the first write failure's message, or an empty
// string when every write landed.
func WriteFailureCause() string {
	writeFailures.mu.Lock()
	defer writeFailures.mu.Unlock()
	return writeFailures.cause
}

// ResetWriteFailures clears the record at a scan boundary: the count belongs to
// the scan that made the writes, not to the process that hosts it.
func ResetWriteFailures() {
	writeFailures.mu.Lock()
	defer writeFailures.mu.Unlock()
	writeFailures.count = 0
	writeFailures.cause = ""
}
