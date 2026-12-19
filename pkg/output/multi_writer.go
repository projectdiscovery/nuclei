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

// Err returns what the writers could not write. The exit path asks the writer
// it holds, which may be this one, whether part of the output was lost.
func (mw *MultiWriter) Err() error {
	var errs []error
	for _, writer := range mw.writers {
		// The interface stays as it was so a caller's own writer keeps
		// compiling; the ones that keep an artifact answer here.
		if reporter, ok := writer.(interface{ Err() error }); ok {
			if err := reporter.Err(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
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

func (mw *MultiWriter) ResultCount() int {
	count := 0
	for _, writer := range mw.writers {
		if count := writer.ResultCount(); count > 0 {
			return count
		}
	}
	return count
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
