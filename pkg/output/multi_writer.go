package output

import (
	"errors"

	"github.com/logrusorgru/aurora/v4"
	"go.uber.org/multierr"
)

type MultiWriter struct {
	writers []Writer
}

var _ Writer = &MultiWriter{}

// NewMultiWriter creates a new MultiWriter instance
func NewMultiWriter(writers ...Writer) *MultiWriter {
	return &MultiWriter{writers: writers}
}

func (mw *MultiWriter) Close() {
	for _, writer := range mw.writers {
		writer.Close()
	}
}

func (mw *MultiWriter) Colorizer() *aurora.Aurora {
	// Return the colorizer of the first writer
	if len(mw.writers) > 0 {
		return mw.writers[0].Colorizer()
	}
	// Default to a no-op colorizer
	return aurora.New(aurora.WithColors(false))
}

func (mw *MultiWriter) Write(event *ResultEvent) error {
	return mw.each(func(writer Writer) error { return writer.Write(event) })
}

func (mw *MultiWriter) WriteFailure(event *InternalWrappedEvent) error {
	return mw.each(func(writer Writer) error { return writer.WriteFailure(event) })
}

func (mw *MultiWriter) Request(templateID, url, requestType string, err error) {
	for _, writer := range mw.writers {
		writer.Request(templateID, url, requestType, err)
	}
}

func (mw *MultiWriter) WriteStoreDebugData(host, templateID, eventType string, data string) {
	for _, writer := range mw.writers {
		writer.WriteStoreDebugData(host, templateID, eventType, data)
	}
}

func (mw *MultiWriter) RequestStatsLog(statusCode, response string) {
	for _, writer := range mw.writers {
		writer.RequestStatsLog(statusCode, response)
	}
}

// ResultCount returns the number of results that reached a sink.
//
// Every writer is given the same records, so their counts differ only where a
// writer skipped a record on purpose or failed to persist one. The largest
// count is the number that was written somewhere; a writer that counts nothing,
// such as the stats writer, does not lower it. The previous version returned
// the first positive count, which was the count of whichever writer happened to
// be first and zero for a stats writer placed before the real one.
func (mw *MultiWriter) ResultCount() int {
	count := 0
	for _, writer := range mw.writers {
		if writerCount := writer.ResultCount(); writerCount > count {
			count = writerCount
		}
	}
	return count
}

// Flush flushes every writer that buffers records. It is what makes the last
// records of a scan reach the file before the scan reports its result.
func (mw *MultiWriter) Flush() error {
	var errs []error
	for _, writer := range mw.writers {
		if buffer, ok := writer.(flusher); ok {
			if err := buffer.Flush(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return multierr.Combine(errs...)
}

// WriteError returns the first error the writers recorded while persisting a
// result, so a scan can end with the truth about its output instead of a clean
// exit over a truncated file.
func (mw *MultiWriter) WriteError() error {
	var errs []error
	for _, writer := range mw.writers {
		if reporter, ok := writer.(errorReporter); ok {
			if err := reporter.WriteError(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return multierr.Combine(errs...)
}

// each runs fn on every writer. A writer that fails does not stop the writers
// after it: a result that could not be written to the output file must still
// reach the upload, tracker and callback writers. A suppressed result is the
// exception: it was dropped on purpose and no writer after it may see it. Errors
// from the writers before it are kept, and errors.Is still finds the suppression.
func (mw *MultiWriter) each(fn func(Writer) error) error {
	var errs []error
	for _, writer := range mw.writers {
		if err := fn(writer); err != nil {
			errs = append(errs, err)
			if errors.Is(err, ErrHoneypotSuppressed) {
				break
			}
		}
	}
	return multierr.Combine(errs...)
}
