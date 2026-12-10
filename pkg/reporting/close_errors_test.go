package reporting

import (
	"errors"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
	"github.com/stretchr/testify/require"
)

type closeRecordingTracker struct {
	err    error
	closed int
}

func (t *closeRecordingTracker) Name() string { return "stub" }
func (t *closeRecordingTracker) CreateIssue(*output.ResultEvent) (*filters.CreateIssueResponse, error) {
	return nil, nil
}
func (t *closeRecordingTracker) CloseIssue(*output.ResultEvent) error {
	t.closed++
	return t.err
}
func (t *closeRecordingTracker) ShouldFilter(*output.ResultEvent) bool { return true }

func TestReportingCloseIssueReachesEveryTracker(t *testing.T) {
	first := &closeRecordingTracker{err: errors.New("first tracker down")}
	second := &closeRecordingTracker{}
	client := &ReportingClient{trackers: []Tracker{first, second}}

	err := client.CloseIssue(&output.ResultEvent{})
	require.ErrorContains(t, err, "first tracker down")
	require.Equal(t, 1, second.closed, "a failing tracker must not stop the ones after it")
}
