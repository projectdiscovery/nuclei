package stats

import (
	"sync"
	"testing"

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

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, db.InsertComponent(ComponentEvent{
				URL: "http://localhost:8080/login", ComponentType: "query", ComponentName: "id", siteName: "localhost:8080",
			}))
			require.NoError(t, db.InsertMatchedRecord(FuzzingEvent{TemplateID: "tpl", StatusCode: 200}))
		}()
	}
	wg.Wait()

	got := db.GetStatistics()
	require.Equal(t, int64(1), got.TotalComponentsTested)
	require.Equal(t, int64(1), got.TotalEndpointsTested)
	require.Equal(t, int64(1), got.TotalTemplatesTested)
	require.Equal(t, int64(50), got.TotalFuzzedRequests)
}
