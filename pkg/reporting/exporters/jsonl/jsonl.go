package jsonl

import (
	"os"
	"sync"

	"github.com/pkg/errors"
	"go.uber.org/multierr"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/exportfile"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// Exporter writes one JSON line per result to a JSONL file.
//
// With batching disabled, which is the default, a result is written when it
// arrives: the file is complete for every finding the scan has reported, a
// stopped scan keeps them, and memory does not grow with the number of
// findings. BatchSize keeps up to that many lines in memory and writes them
// together, which trades that for fewer write calls.
type Exporter struct {
	options *Options
	mutex   *sync.Mutex
	// rows holds the marshaled lines waiting for the batch to fill.
	rows       [][]byte
	outputFile *os.File
	// seekable is false for a pipe or a device, where a line has to be written
	// in order instead of at an offset.
	seekable bool
	// written is the length of the file, which is also the offset the next
	// line goes to. A failed write is rolled back to it, so a half-written
	// line cannot swallow the next result.
	written int64
	closed  bool
	// broken records a partial line that could not be removed.
	broken error
}

// Options contains the configuration options for JSONL exporter client
type Options struct {
	// File is the file to export found JSONL result to
	File string `yaml:"file"`
	// OmitRaw whether to exclude the raw request and response from the output
	OmitRaw bool `yaml:"omit-raw"`
	// BatchSize the number of records to keep in memory before writing them out to the JSONL file or 0 to disable
	// batching (default). Batching disabled means every result is written as it arrives.
	BatchSize int `yaml:"batch-size"`
}

// defaultFile is used when no file is configured.
const defaultFile = "nuclei-results.jsonl"

// errClosed is returned when a result arrives after the exporter was closed.
var errClosed = errors.New("JSONL report is already closed")

// New creates a new JSONL exporter integration client based on options.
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

// Export writes the passed result event to the JSONL file, or holds it until
// the batch fills when batching is configured.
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
		return errors.Wrap(err, "failed to generate row for JSONL report")
	}
	// The trailing newline is what makes this a JSONL line.
	obj = append(obj, '\n')

	if exporter.options.BatchSize > 0 {
		exporter.rows = append(exporter.rows, obj)
		if len(exporter.rows) >= exporter.options.BatchSize {
			return exporter.flushLocked()
		}
		return nil
	}

	// Batching disabled: the result goes to the file now, so the report on disk
	// never lags behind the scan and the exporter holds nothing between calls.
	return exporter.writeRowLocked(obj)
}

// WriteRows writes all rows waiting in memory to the JSONL file and drops them.
func (exporter *Exporter) WriteRows() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()
	return exporter.flushLocked()
}

// flushLocked writes the pending rows in order. A row that cannot be written
// stays queued with the ones after it, so a failure does not silently drop the
// rest of the batch.
func (exporter *Exporter) flushLocked() error {
	if exporter.broken != nil {
		return exporter.broken
	}
	for len(exporter.rows) > 0 {
		if err := exporter.writeRowLocked(exporter.rows[0]); err != nil {
			return err
		}
		exporter.rows = exporter.rows[1:]
	}
	return nil
}

// openLocked creates the report file the first time a row is written, so a
// scan that finds nothing leaves the path alone until Close.
func (exporter *Exporter) openLocked() error {
	if exporter.outputFile != nil {
		return nil
	}
	file, err := os.OpenFile(exporter.options.File, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return errors.Wrap(err, "failed to create JSONL file")
	}
	exporter.outputFile = file
	exporter.written = 0
	exporter.seekable = exportfile.IsSeekable(file)
	return nil
}

// writeRowLocked appends one marshaled line to the file, opening it first when
// this is the first row.
func (exporter *Exporter) writeRowLocked(obj []byte) error {
	if err := exporter.openLocked(); err != nil {
		return err
	}
	// Write at the tracked length rather than at the file's current offset: a
	// rolled back partial line must not leave the next result behind a hole. A
	// pipe has no offset, so it is written in order.
	var n int
	var err error
	if exporter.seekable {
		n, err = exporter.outputFile.WriteAt(obj, exporter.written)
	} else {
		n, err = exporter.outputFile.Write(obj)
	}
	exporter.written += int64(n)
	if err != nil {
		// Drop a partial line: the next result must start on a line of its own.
		exporter.rollbackPartialLocked(n)
		return multierr.Combine(errors.Wrap(err, "failed to append JSONL line"), exporter.broken)
	}
	return nil
}

// rollbackPartialLocked drops the bytes of a line that only partly reached the
// file, so the next result starts on a line of its own instead of behind half
// a result.
func (exporter *Exporter) rollbackPartialLocked(n int) {
	if n <= 0 || exporter.outputFile == nil {
		return
	}
	if err := exporter.outputFile.Truncate(exporter.written - int64(n)); err != nil {
		exporter.broken = errors.Wrap(err, "failed to roll back partial JSONL line")
		return
	}
	exporter.written -= int64(n)
}

// Close writes the rows still held by batching, then closes the file. It is
// safe to call more than once.
func (exporter *Exporter) Close() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if exporter.closed {
		return nil
	}
	exporter.closed = true

	var errs []error
	flushErr := exporter.flushLocked()
	if flushErr != nil {
		errs = append(errs, flushErr)
	}
	if exporter.outputFile == nil && flushErr == nil {
		// A scan that found nothing still leaves an empty report, as it did when
		// every row was written at the end.
		if err := exporter.openLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if exporter.outputFile != nil {
		if err := exporter.outputFile.Close(); err != nil {
			errs = append(errs, errors.Wrap(err, "failed to close JSONL file"))
		}
	}
	return multierr.Combine(errs...)
}
