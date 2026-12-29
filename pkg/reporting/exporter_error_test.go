package reporting

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
)

type failingTracker struct{ err error }

func (t failingTracker) Name() string                          { return "failing" }
func (t failingTracker) ShouldFilter(*output.ResultEvent) bool { return true }
func (t failingTracker) CloseIssue(*output.ResultEvent) error  { return nil }
func (t failingTracker) CreateIssue(*output.ResultEvent) (*filters.CreateIssueResponse, error) {
	return nil, t.err
}

type failingExporter struct{ err error }

func (e failingExporter) Export(*output.ResultEvent) error { return e.err }
func (e failingExporter) Close() error                     { return nil }

// An exporter failure is typed so a caller can tell it from a tracker failure
// even when CreateIssue joins several failures together.
func TestReportingClientTypesExporterFailure(t *testing.T) {
	trackerCause := errors.New("tracker down")
	exporterCause := errors.New("disk full")

	client := &ReportingClient{
		options:   &Options{},
		trackers:  []Tracker{failingTracker{err: trackerCause}},
		exporters: []Exporter{failingExporter{err: exporterCause}},
	}
	err := client.CreateIssue(&output.ResultEvent{})
	require.Error(t, err)
	require.ErrorIs(t, err, trackerCause)
	require.ErrorIs(t, err, exporterCause)
	var exporterErr *ExporterError
	require.ErrorAs(t, err, &exporterErr)
	require.ErrorIs(t, exporterErr, exporterCause)

	trackerOnly := &ReportingClient{
		options:  &Options{},
		trackers: []Tracker{failingTracker{err: trackerCause}},
	}
	err = trackerOnly.CreateIssue(&output.ResultEvent{})
	require.ErrorIs(t, err, trackerCause)
	var notExporter *ExporterError
	require.False(t, errors.As(err, &notExporter))
}
