package jsonl

import (
	"sync"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/exportfile"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

type Exporter struct {
	options *Options
	mutex   *sync.Mutex
	rows    []output.ResultEvent
	report  *exportfile.Report
	closed  bool
}

// Options contains the configuration options for JSONL exporter client
type Options struct {
	// File is the file to export found JSONL result to
	File string `yaml:"file"`
	// OmitRaw whether to exclude the raw request and response from the output
	OmitRaw bool `yaml:"omit-raw"`
	// BatchSize the number of records to keep in memory before writing them out
	// to the JSONL file. Every record is written as it is exported when it is 0
	// (default) or 1, so a scan that is killed keeps what it had already found.
	BatchSize int `yaml:"batch-size"`
}

// defaultFile is used when no file is configured.
const defaultFile = "nuclei-results.jsonl"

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
	// The file is opened by the first write, not here: a scan that never starts
	// must not truncate the report of the last one.
	return &Exporter{mutex: &sync.Mutex{}, options: opts}, nil
}

// Export writes the passed result event to the JSONL file. Every record is a
// line of its own, so a reader can follow the file while the scan runs.
func (exporter *Exporter) Export(event *output.ResultEvent) error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if exporter.closed {
		return errors.New("JSONL exporter is closed")
	}

	// Work on a copy: every exporter is handed the same event.
	row := *event
	if exporter.options.OmitRaw {
		row.Request = ""
		row.Response = ""
		row.CURLCommand = ""
	}
	exporter.rows = append(exporter.rows, row)

	if exporter.options.BatchSize > 1 && len(exporter.rows) < exporter.options.BatchSize {
		return nil
	}
	return exporter.writeRows()
}

// WriteRows writes the pending rows to the JSONL file.
func (exporter *Exporter) WriteRows() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	return exporter.writeRows()
}

// writeRows writes the pending rows; the caller holds the mutex.
func (exporter *Exporter) writeRows() error {
	if exporter.report == nil {
		report, err := exportfile.OpenStream(exporter.options.File, nil)
		if err != nil {
			return errors.Wrap(err, "failed to create JSONL file")
		}
		exporter.report = report
	}

	for _, row := range exporter.rows {
		// One line per record: the encoder adds the newline in the same write.
		obj, err := json.Marshal(row)
		if err != nil {
			return errors.Wrap(err, "failed to generate row for JSONL report")
		}
		if err := exporter.report.WriteLine(obj); err != nil {
			return errors.Wrap(err, "failed to append JSONL line")
		}
	}
	exporter.rows = nil

	return nil
}

// Close writes the rows that are still pending and finishes the file. A scan
// that found nothing leaves an empty file rather than the report of the last
// one.
func (exporter *Exporter) Close() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if exporter.closed {
		return nil
	}
	exporter.closed = true

	err := exporter.writeRows()
	if exporter.report != nil {
		if commitErr := exporter.report.Commit(); err == nil {
			err = commitErr
		}
	}
	return err
}
