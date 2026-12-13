package reporting

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/dedupe"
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
	shared *trackerLoad
	calls  atomic.Int32
}

// trackerLoad counts the tracker calls in flight across every tracker of a
// test, which is what the client's bound applies to.
type trackerLoad struct {
	inFlight atomic.Int32
	peak     atomic.Int32
	calls    atomic.Int32
}

func (l *trackerLoad) enter() {
	l.calls.Add(1)
	current := l.inFlight.Add(1)
	for {
		peak := l.peak.Load()
		if current <= peak || l.peak.CompareAndSwap(peak, current) {
			return
		}
	}
}

func (l *trackerLoad) leave() { l.inFlight.Add(-1) }

func (s *slowTracker) Name() string { return s.name }

func (s *slowTracker) CreateIssue(*output.ResultEvent) (*filters.CreateIssueResponse, error) {
	s.calls.Add(1)
	if s.shared != nil {
		s.shared.enter()
		defer s.shared.leave()
	}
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
		trackers: trackers,
		options:  &Options{},
		stats:    stats,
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

// A scan that reports to one tracker is not throttled: the trackers of one
// result run together, and nothing bounds how many results report at once, so
// four results reported together put sixteen calls in flight rather than
// waiting on a slot shared across the scan.
func TestCreateIssueDoesNotBoundTrackerCallsAcrossResults(t *testing.T) {
	load := &trackerLoad{}
	trackerList := make([]Tracker, 0, 4)
	for i := 0; i < 4; i++ {
		trackerList = append(trackerList, &slowTracker{
			name:   "tracker-" + string(rune('a'+i)),
			delay:  20 * time.Millisecond,
			shared: load,
		})
	}
	client := newTrackerClient(trackerList...)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			event := &output.ResultEvent{TemplateID: "unbounded", Host: "example.com"}
			_ = client.CreateIssue(event)
		}()
	}
	wg.Wait()

	require.Greater(t, load.peak.Load(), int32(4), "the trackers of every result run together, with no scan-wide bound")
	require.EqualValues(t, 16, load.calls.Load(), "every tracker of every result is called")
}

// A dedupe storage that cannot record a result is an error the caller must see,
// even when every tracker succeeds: the same issue may be reported again.
func TestCreateIssueKeepsDedupeError(t *testing.T) {
	storage, err := dedupe.New(t.TempDir())
	require.NoError(t, err)
	storage.Close()

	tracker := &slowTracker{name: "gitlab", delay: time.Millisecond}
	client := newTrackerClient(tracker)
	client.dedupe = storage

	event := &output.ResultEvent{TemplateID: "dedupe", Host: "example.com"}
	require.Error(t, client.CreateIssue(event))
	require.Len(t, event.IssueTrackers, 1, "the trackers still report the result")
}
