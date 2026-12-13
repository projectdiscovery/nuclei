package progress

import (
	"testing"

	"github.com/projectdiscovery/clistats"
	"github.com/stretchr/testify/require"
)

// A stats client that has counters but has not registered its statics yet
// reports no elapsed time at all. Dividing the request count by it gives Inf,
// which uint64 turns into a garbage number in the metrics JSON.
func TestMetricsMapRPSWithoutElapsedTime(t *testing.T) {
	stats := &statsClientSpy{
		counters: map[string]uint64{"requests": 10, "total": 40},
	}

	results := metricsMap(stats)

	require.Equal(t, "0", results["rps"])
}

// clistats.DefaultOptions is a package level value. A ticker that takes its
// address writes its own port into it, so the next ticker in the same process
// starts from the port of the previous one.
func TestNewStatsTickerDoesNotMutateDefaultOptions(t *testing.T) {
	original := clistats.DefaultOptions
	t.Cleanup(func() { clistats.DefaultOptions = original })

	clistats.DefaultOptions.ListenPort = 4321

	ticker, err := NewStatsTicker(0, true, false, false, 9999)
	require.NoError(t, err)
	t.Cleanup(ticker.Stop)

	require.Equal(t, 4321, clistats.DefaultOptions.ListenPort, "creating a ticker must not change the shared default options")
}
