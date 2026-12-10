package stats

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_NewStatsDatabase(t *testing.T) {
	db, err := NewSimpleStats()
	require.NoError(t, err)

	err = db.InsertMatchedRecord(FuzzingEvent{
		URL:           "http://localhost:8080/login",
		TemplateID:    "apache-struts2-001",
		ComponentType: "path",
		ComponentName: "/login",
		PayloadSent:   "/login'\"><",
		StatusCode:    401,
	})
	require.NoError(t, err)

	//os.Remove("test.stats.db")
}

func TestSimpleStatsUniqueCountsUnderConcurrency(t *testing.T) {
	db, err := NewSimpleStats()
	require.NoError(t, err)

	// all goroutines start together so their reads overlap as much as the
	// scheduler allows. This is a smoke test for the counting: it does not
	// fail on the load-then-store version, whose read and store are too close
	// together to interleave on their own
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 50 {
		wg.Go(func() {
			<-start
			assert.NoError(t, db.InsertComponent(ComponentEvent{
				URL: "http://localhost:8080/login", ComponentType: "query", ComponentName: "id", siteName: "localhost:8080",
			}))
			assert.NoError(t, db.InsertMatchedRecord(FuzzingEvent{TemplateID: "tpl", StatusCode: 200}))
		})
	}
	close(start)
	wg.Wait()

	got := db.GetStatistics()
	require.Equal(t, int64(1), got.TotalComponentsTested)
	require.Equal(t, int64(1), got.TotalEndpointsTested)
	require.Equal(t, int64(1), got.TotalTemplatesTested)
	require.Equal(t, int64(50), got.TotalFuzzedRequests)
}
