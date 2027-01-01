package fuzz

import (
	"context"
	"net/http"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	fuzzStats "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/stats"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// TestExecuteRecordsComponentNameNotValue checks that the fuzz stats count a
// query parameter once, whatever value the target request carries.
func TestExecuteRecordsComponentNameNotValue(t *testing.T) {
	tracker, err := fuzzStats.NewTracker()
	require.NoError(t, err)
	defer tracker.Close()

	rule := &Rule{
		Part: component.RequestQueryComponent,
		Type: "replace",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{"payload"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables:   newFuzzTestVariables(),
		Options:     &types.Options{},
		FuzzStatsDB: tracker,
	}))

	for _, target := range []string{
		"http://127.0.0.1/echo?p=first",
		"http://127.0.0.1/echo?p=second",
		"http://127.0.0.1/echo?p=third",
	} {
		req, err := retryablehttp.NewRequest(http.MethodGet, target, nil)
		require.NoError(t, err)

		err = rule.Execute(&ExecuteRuleInput{
			Input:       contextargs.NewWithInput(context.Background(), target),
			BaseRequest: req,
			Callback:    func(GeneratedRequest) bool { return true },
		})
		require.NoError(t, err)
	}

	require.Equal(t, int64(1), tracker.GetStats().TotalComponentsTested)
}
