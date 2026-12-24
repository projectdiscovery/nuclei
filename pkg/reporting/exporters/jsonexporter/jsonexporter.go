package jsonexporter

import (
	"os"
	"sync"

	"github.com/pkg/errors"
	"go.uber.org/multierr"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/exportfile"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// Exporter writes the results to one JSON array as they arrive.
//
// The array is kept valid on disk after every result: the file holds
// "[" results "]", and appending a result overwrites the closing bracket with
// "," result "]" (or replaces the empty array's bracket for the first result).
// Two things follow from that. A scan that is stopped or killed keeps every
// finding whose append finished, because the results are in the file and not in
// the exporter, and only an append that was in flight when the process died can
// leave the array needing repair. And memory does not grow with the number of
// findings, since a result is written and dropped instead of being held until
// the scan ends.
//
// A target that cannot be written at an offset, such as a pipe behind
// "-je /dev/stdout", is written in order instead: "[" and the results as they
// arrive, then "]" at Close, which a reader parses once it reaches the end.
type Exporter struct {
	options *Options
	mutex   *sync.Mutex

	// file is opened when the first result arrives, so a scan that finds
	// nothing leaves the path alone until Close writes the empty report.
	file *os.File
	// seekable is false for a pipe or a device, where the closing bracket
	// cannot be overwritten and the array is written in order instead.
	seekable bool
	// size is the length of the file, which always ends with the array's
	// closing bracket.
	size int64
	// rows is the number of results already written to the file.
	rows int
	// writeErr is the first failure to append a result. Close reports it, so a
	// finding that did not reach the report is not lost silently.
	writeErr error
	// broken is set when a failure left the report invalid. Later results are
	// refused from then on: there is no whole array left to append to.
	broken error
	closed bool
}

// Options contains the configuration options for JSON exporter client
type Options struct {
	// File is the file to export found JSON result to
	File    string `yaml:"file"`
	OmitRaw bool   `yaml:"omit-raw"`
}

// defaultFile is used when no file is configured.
const defaultFile = "nuclei-results.json"

// errClosed is returned when a result arrives after the exporter was closed.
var errClosed = errors.New("JSON report is already closed")

// openReport and closeReport are the two document states of the array. The
// file always ends with closeReport, which the next append overwrites.
const (
	openReport  = "["
	closeReport = "]"
)

// New creates a new JSON exporter integration client based on options.
func New(options *Options) (*Exporter, error) {
	// An empty block in the generated reporting config must not end in a failed
	// write after the scan: fall back to a default file, as the CSV and PDF
	// exporters do, and check it can be written now.
	opts := &Options{}
	if options != nil {
		*opts = *options
	}
	if opts.File == "" {
		opts.File = defaultFile
	}
	if err := exportfile.CheckWritable(opts.File); err != nil {
		return nil, err
	}
	exporter := &Exporter{
		mutex:   &sync.Mutex{},
		options: opts,
	}
	return exporter, nil
}

// Export appends the passed result event to the JSON report. The result is on
// disk when this returns, and the file parses as a JSON array that contains it.
func (exporter *Exporter) Export(event *output.ResultEvent) error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if exporter.closed {
		return errClosed
	}
	if exporter.broken != nil {
		return exporter.broken
	}

	// Work on a copy: every exporter is handed the same event.
	row := *event
	if exporter.options.OmitRaw {
		row.Request = ""
		row.Response = ""
		row.CURLCommand = ""
	}

	obj, err := json.Marshal(row)
	if err != nil {
		return errors.Wrap(err, "failed to generate row for JSON report")
	}

	if exporter.file == nil {
		if opened, err := exporter.openLocked(); err != nil {
			// If opening failed before we touched the report, the next row can retry.
			return exporter.failLocked(err, opened)
		}
	}

	if !exporter.seekable {
		return exporter.appendSequentialLocked(obj)
	}

	// Overwrite the closing bracket with the separator this result needs, the
	// result itself and a fresh closing bracket.
	payload := make([]byte, 0, len(obj)+2)
	if exporter.rows > 0 {
		payload = append(payload, ',')
	}
	payload = append(payload, obj...)
	payload = append(payload, closeReport...)

	offset := exporter.size - int64(len(closeReport))
	written, err := exporter.file.WriteAt(payload, offset)
	if err != nil {
		appendErr := errors.Wrap(err, "failed to append to JSON report")
		if written == 0 {
			// Nothing reached the file, so the array is still whole and there is
			// nothing to restore. Trying anyway would remove its bracket on a
			// full disk that refuses the write that puts the bracket back.
			return exporter.failLocked(appendErr, false)
		}
		// Put the array back the way it was before the failed append, so the
		// report keeps parsing instead of ending in half a result.
		if rollbackErr := exporter.restoreLocked(); rollbackErr != nil {
			return exporter.failLocked(multierr.Combine(appendErr, rollbackErr), true)
		}
		return exporter.failLocked(appendErr, false)
	}
	exporter.size = offset + int64(len(payload))
	exporter.rows++
	return nil
}

// appendSequentialLocked adds a result to a target that cannot be written at
// an offset. The closing bracket is written at Close instead, since there is no
// way to put it back afterwards.
func (exporter *Exporter) appendSequentialLocked(obj []byte) error {
	payload := make([]byte, 0, len(obj)+1)
	if exporter.rows > 0 {
		payload = append(payload, ',')
	}
	payload = append(payload, obj...)
	written, err := exporter.file.Write(payload)
	if err != nil {
		appendErr := errors.Wrap(err, "failed to append to JSON report")
		if written == 0 {
			// Nothing reached the target, so the array is still whole and the
			// next result can append after the last one.
			return exporter.failLocked(appendErr, false)
		}
		// A target written in order cannot be rolled back, so half a result
		// stays where it is and the array cannot be closed.
		return exporter.failLocked(appendErr, true)
	}
	exporter.rows++
	return nil
}

// openLocked creates the report. The result reports whether a failure left the
// target in a state a later result cannot write to: a file handle that failed to
// take the empty array is closed here, so the next result opens it again, while a
// target written in order that took part of the opening bracket cannot be opened
// again without repeating it.
func (exporter *Exporter) openLocked() (opened bool, err error) {
	// Write only: the exporter never reads the handle, and a report file that
	// is write-only is still a report file it can keep.
	file, err := os.OpenFile(exporter.options.File, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return false, errors.Wrap(err, "failed to create JSON report")
	}
	exporter.file = file
	exporter.size = 0
	exporter.seekable = exportfile.IsSeekable(file)
	if !exporter.seekable {
		written, err := file.Write([]byte(openReport))
		if err != nil {
			_ = file.Close()
			exporter.file = nil
			createErr := errors.Wrap(err, "failed to create JSON report")
			if written == 0 {
				// Nothing reached the target, so the next result can open it
				// again without a second opening bracket.
				return false, createErr
			}
			// A target written in order may already hold part of the opening
			// bracket, and a second result would append another one.
			return true, createErr
		}
		return true, nil
	}
	empty := openReport + closeReport
	if _, err := file.WriteAt([]byte(empty), 0); err != nil {
		_ = file.Close()
		exporter.file = nil
		// Nothing is open and the file can be created again, so the next result
		// is not refused: a full disk that clears is a report that still gets
		// written.
		return false, errors.Wrap(err, "failed to create JSON report")
	}
	exporter.size = int64(len(empty))
	return true, nil
}

// restoreLocked returns the file to the last complete array after a partial
// append: put the closing bracket back first, which the write overwrote, and
// only then drop the bytes of the result that did not finish. Doing it in this
// order means a disk that refuses the bracket leaves the bytes alone instead of
// removing the bracket and then failing to put it back.
func (exporter *Exporter) restoreLocked() error {
	bracketAt := exporter.size - int64(len(closeReport))
	if _, err := exporter.file.WriteAt([]byte(closeReport), bracketAt); err != nil {
		return errors.Wrap(err, "failed to restore JSON report")
	}
	if err := exporter.file.Truncate(exporter.size); err != nil {
		return errors.Wrap(err, "failed to restore JSON report")
	}
	return nil
}

// failLocked records the first failure to write a result and returns it. A
// later result is refused only when the failure left the report invalid: a
// failure that kept the array whole leaves the next result something to append
// to, and the result it lost is still reported, because Close returns that first
// failure.
func (exporter *Exporter) failLocked(err error, broken bool) error {
	if exporter.writeErr == nil {
		exporter.writeErr = err
	}
	if broken && exporter.broken == nil {
		exporter.broken = err
	}
	return err
}

// Close closes the report. It is safe to call more than once, and it reports a
// write failure that happened while the scan was running, since that is a lost
// report the user has to hear about.
func (exporter *Exporter) Close() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if exporter.closed {
		return nil
	}
	exporter.closed = true

	var errs []error
	if exporter.file == nil {
		// A scan that found nothing still leaves an empty report, as it did
		// when the whole array was written at the end.
		if _, err := exporter.openLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if exporter.file != nil && !exporter.seekable && exporter.broken == nil {
		// Nothing can be rewritten on this target, so the array is closed here.
		if _, err := exporter.file.Write([]byte(closeReport)); err != nil {
			errs = append(errs, errors.Wrap(err, "failed to close JSON report"))
		}
	}
	if exporter.file != nil {
		if err := exporter.file.Close(); err != nil {
			errs = append(errs, errors.Wrap(err, "failed to close JSON report"))
		}
	}
	if exporter.writeErr != nil {
		errs = append(errs, exporter.writeErr)
	}
	return multierr.Combine(errs...)
}
