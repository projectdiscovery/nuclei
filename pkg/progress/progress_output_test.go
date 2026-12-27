package progress

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/clistats"
	"github.com/projectdiscovery/freeport"
	"github.com/stretchr/testify/require"
)

func captureProgressOutput(t *testing.T) func() string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	stderr := os.Stderr
	os.Stderr = file
	t.Cleanup(func() {
		os.Stderr = stderr
		_ = file.Close()
	})
	return func() string {
		content, err := os.ReadFile(file.Name())
		require.NoError(t, err)
		return string(content)
	}
}

func TestMetricsScrapesDoNotPrintStats(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%t", jsonOutput), func(t *testing.T) {
			readOutput := captureProgressOutput(t)
			port, err := freeport.GetFreeTCPPort("127.0.0.1")
			require.NoError(t, err)
			progress, err := NewStatsTicker(-1, true, jsonOutput, false, port.Port)
			require.NoError(t, err)
			stats := progress.(*StatsTicker).stats.(*clistats.Statistics)
			progress.Init(2, 3, 10)
			t.Cleanup(progress.Stop)
			progress.IncrementRequests()

			client := &http.Client{Timeout: 2 * time.Second}
			endpoint := fmt.Sprintf("http://127.0.0.1:%d/metrics", stats.Options.ListenPort)
			for range 3 {
				res, err := client.Get(endpoint)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, res.StatusCode)
				var metric struct {
					Summary string `json:"summary"`
				}
				decodeErr := json.NewDecoder(res.Body).Decode(&metric)
				_ = res.Body.Close()
				require.NoError(t, decodeErr)
				if jsonOutput {
					require.Contains(t, metric.Summary, `"requests":"1"`)
				} else {
					require.Contains(t, metric.Summary, "Requests: 1/10")
				}
			}
			got := readOutput()
			require.Empty(t, got, "three metrics scrapes wrote %d CLI lines with periodic output disabled", strings.Count(got, "\n"))
		})
	}
}

func TestStopPrintsOneFinalSummary(t *testing.T) {
	readOutput := captureProgressOutput(t)
	ticker := &StatsTicker{active: true, outputJSON: true, stats: &statsClientSpy{}, tickDuration: -1}
	ticker.Init(2, 3, 10)
	ticker.IncrementRequests()
	ticker.Stop()
	ticker.Stop()

	output := readOutput()
	require.Equal(t, 1, strings.Count(output, "\n"), "completion + cleanup wrote duplicate final stats: %s", output)
	var summary map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(output), &summary))
	require.Equal(t, "1", summary["requests"])
}

func TestPeriodicStatsDoNotDependOnMetricsServer(t *testing.T) {
	readOutput := captureProgressOutput(t)
	stats := &statsClientSpy{}
	ticker := &StatsTicker{active: true, outputJSON: true, stats: stats, tickDuration: 20 * time.Millisecond}
	ticker.Init(2, 3, 10)
	t.Cleanup(ticker.Stop)
	deadline := time.Now().Add(time.Second)
	for !strings.Contains(readOutput(), "\n") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	require.Contains(t, readOutput(), "\n", "the periodic update must not depend on a metrics request")

	ticker.Stop()
	output := readOutput()
	rows := strings.Split(strings.TrimSpace(output), "\n")
	require.GreaterOrEqual(t, len(rows), 2, "expected a periodic update and a final summary")
	for _, row := range rows {
		var summary map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(row), &summary))
		require.Equal(t, "10", summary["total"])
	}
	time.Sleep(3 * ticker.tickDuration)
	require.Equal(t, output, readOutput(), "stderr must not change after the final summary")
}
