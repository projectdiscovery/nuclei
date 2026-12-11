package jsonexporter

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
	report  *exportfile.Report
	// written counts the records already in the array, so the separator goes
	// between them and not before the first one.
	written int
	closed  bool
}

// Options contains the configuration options for JSON exporter client
type Options struct {
	// File is the file to export found JSON result to
	File    string `yaml:"file"`
	OmitRaw bool   `yaml:"omit-raw"`
}

// defaultFile is used when no file is configured.
const defaultFile = "nuclei-results.json"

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
	// The report is opened by the first write, not here: a scan that never
	// starts must not replace the report of the last one.
	return &Exporter{mutex: &sync.Mutex{}, options: opts}, nil
}

// Export writes the passed result event to the JSON array of the report. The
// array is written as the scan runs, so the whole result set is never held in
// memory, and the file only appears at its path once it is complete.
func (exporter *Exporter) Export(event *output.ResultEvent) error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if exporter.closed {
		return errors.New("JSON exporter is closed")
	}

	// Work on a copy: every exporter is handed the same event.
	row := *event
	if exporter.options.OmitRaw {
		row.Request = ""
		row.Response = ""
		row.CURLCommand = ""
	}

	if err := exporter.open(); err != nil {
		return err
	}
	obj, err := json.Marshal(row)
	if err != nil {
		return errors.Wrap(err, "failed to generate JSON report")
	}
	if exporter.written > 0 {
		if _, err := exporter.report.Write([]byte(",")); err != nil {
			return errors.Wrap(err, "failed to write JSON report")
		}
	}
	if _, err := exporter.report.Write(obj); err != nil {
		return errors.Wrap(err, "failed to write JSON report")
	}
	exporter.written++

	return nil
}

// open starts the array; the caller holds the mutex.
func (exporter *Exporter) open() error {
	if exporter.report != nil {
		return nil
	}
	report, err := exportfile.OpenReplace(exporter.options.File, nil)
	if err != nil {
		return errors.Wrap(err, "failed to create JSON file")
	}
	if _, err := report.Write([]byte("[")); err != nil {
		return errors.Wrap(err, "failed to write JSON report")
	}
	exporter.report = report

	return nil
}

// Close finishes the array and puts the report in place. A scan that found
// nothing writes an empty array rather than the report of the last one.
func (exporter *Exporter) Close() error {
	exporter.mutex.Lock()
	defer exporter.mutex.Unlock()

	if exporter.closed {
		return nil
	}
	exporter.closed = true

	if err := exporter.open(); err != nil {
		return err
	}
	if _, err := exporter.report.Write([]byte("]")); err != nil {
		return errors.Wrap(err, "failed to write JSON report")
	}

	return exporter.report.Commit()
}
