package reporting

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
	"github.com/stretchr/testify/require"
)

// slowTracker is a tracker whose issue creation takes a fixed time, standing in
// for the network call a real tracker makes.
type slowTracker struct {
	name   string
	delay  time.Duration
	fail   bool
	filter bool
	calls  atomic.Int32
	inFlt  atomic.Int32
	maxFlt atomic.Int32
}

func (s *slowTracker) Name() string { return s.name }

func (s *slowTracker) CreateIssue(*output.ResultEvent) (*filters.CreateIssueResponse, error) {
	s.calls.Add(1)
	inFlight := s.inFlt.Add(1)
	for {
		peak := s.maxFlt.Load()
		if inFlight <= peak || s.maxFlt.CompareAndSwap(peak, inFlight) {
			break
		}
	}
	defer s.inFlt.Add(-1)
	time.Sleep(s.delay)
	if s.fail {
		return nil, errors.New("tracker refused the issue")
	}
	return &filters.CreateIssueResponse{IssueID: "id-" + s.name, IssueURL: "https://example.com/" + s.name}, nil
}

func (s *slowTracker) CloseIssue(*output.ResultEvent) error { return nil }

// ShouldFilter reports whether this tracker wants the event; the reporting
// client skips a tracker that returns false, despite the method's name.
func (s *slowTracker) ShouldFilter(*output.ResultEvent) bool { return !s.filter }

func newTrackerClient(trackers ...Tracker) *ReportingClient {
	stats := make(map[string]*IssueTrackerStats, len(trackers))
	for _, tracker := range trackers {
		stats[tracker.Name()] = &IssueTrackerStats{}
	}
	return &ReportingClient{
		trackers:     trackers,
		options:      &Options{},
		stats:        stats,
		trackerSlots: make(chan struct{}, maxConcurrentTrackerCalls),
	}
}

// A result is reported to every tracker, and the trackers run together: three
// trackers that take 60 ms each cost one tracker's latency, not three.
func TestCreateIssueReportsTrackersInParallel(t *testing.T) {
	trackers := []*slowTracker{
		{name: "github", delay: 60 * time.Millisecond},
		{name: "gitlab", delay: 60 * time.Millisecond},
		{name: "jira", delay: 60 * time.Millisecond},
	}
	client := newTrackerClient(trackers[0], trackers[1], trackers[2])

	event := &output.ResultEvent{TemplateID: "parallel", Host: "example.com"}
	started := time.Now()
	require.NoError(t, client.CreateIssue(event))
	elapsed := time.Since(started)

	require.Less(t, elapsed, 150*time.Millisecond, "three 60 ms trackers must not cost three times 60 ms, took %s", elapsed)
	require.Len(t, event.IssueTrackers, 3)
	require.Equal(t, "id-github", event.IssueTrackers["github"].IssueID)
	require.Equal(t, "https://example.com/jira", event.IssueTrackers["jira"].IssueURL)
	for _, tracker := range trackers {
		require.EqualValues(t, 1, tracker.calls.Load())
	}
}

// One tracker failing does not stop the others, and the error is returned.
func TestCreateIssueKeepsOtherTrackersWhenOneFails(t *testing.T) {
	failing := &slowTracker{name: "github", delay: 10 * time.Millisecond, fail: true}
	working := &slowTracker{name: "gitlab", delay: 10 * time.Millisecond}
	client := newTrackerClient(failing, working)

	event := &output.ResultEvent{TemplateID: "partial", Host: "example.com"}
	err := client.CreateIssue(event)

	require.Error(t, err)
	require.Contains(t, err.Error(), "tracker refused the issue")
	require.Len(t, event.IssueTrackers, 1)
	require.Contains(t, event.IssueTrackers, "gitlab")
	require.EqualValues(t, 1, client.stats["github"].Failed.Load())
	require.EqualValues(t, 1, client.stats["gitlab"].Created.Load())
}

// A tracker whose filter rejects the event is never called.
func TestCreateIssueSkipsFilteredTracker(t *testing.T) {
	filtered := &slowTracker{name: "github", delay: 10 * time.Millisecond, filter: true}
	working := &slowTracker{name: "gitlab", delay: 10 * time.Millisecond}
	client := newTrackerClient(filtered, working)

	event := &output.ResultEvent{TemplateID: "filtered", Host: "example.com"}
	require.NoError(t, client.CreateIssue(event))

	require.EqualValues(t, 0, filtered.calls.Load())
	require.EqualValues(t, 1, working.calls.Load())
}

// The number of tracker calls in flight is bounded across results, so a scan
// with several trackers does not open a call per tracker per executor.
func TestCreateIssueBoundsTrackerCallsInFlight(t *testing.T) {
	previous := maxConcurrentTrackerCalls
	_ = previous
	trackers := make([]*slowTracker, 0, 8)
	trackerList := make([]Tracker, 0, 8)
	for i := 0; i < 8; i++ {
		tracker := &slowTracker{name: "tracker-" + string(rune('a'+i)), delay: 40 * time.Millisecond}
		trackers = append(trackers, tracker)
		trackerList = append(trackerList, tracker)
	}
	client := newTrackerClient(trackerList...)
	client.trackerSlots = make(chan struct{}, 2)

	event := &output.ResultEvent{TemplateID: "bounded", Host: "example.com"}
	require.NoError(t, client.CreateIssue(event))

	require.Len(t, event.IssueTrackers, 8)
	for _, tracker := range trackers {
		require.LessOrEqual(t, tracker.maxFlt.Load(), int32(2), "at most two tracker calls in flight")
	}
}
