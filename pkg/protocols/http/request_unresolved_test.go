package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"testing"

	"github.com/stretchr/testify/require"

	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// A request with unresolved variables is a skip on every HTTP path, not an
// error, and counts as a processed request.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; testutils.Init state is shared
func TestUnresolvedVariablesAreSkippedOnEveryHTTPPath(t *testing.T) {
	payloads := map[string]any{"v": []string{"1", "2", "3"}}
	const (
		unresolvedSelfContained  = "http://127.0.0.1:1/?x={{missing}}&v={{v}}"
		unresolvedTargetRelative = "{{BaseURL}}/?x={{missing}}&v={{v}}"
	)

	tests := []struct {
		name    string
		request *httpprotocol.Request
		total   int64
		skipped int64
	}{
		{
			name: "sequential self-contained",
			request: &httpprotocol.Request{
				ID: "unresolved-sequential", SelfContained: true, Method: methodGet(),
				Path: []string{"http://127.0.0.1:1/?x={{missing}}"},
			},
			total: 1, skipped: 1,
		},
		{
			name: "parallel self-contained",
			request: &httpprotocol.Request{
				ID: "unresolved-parallel", SelfContained: true, Method: methodGet(),
				Path: []string{unresolvedSelfContained}, Threads: 2, Payloads: payloads,
			},
			total: 3, skipped: 3,
		},
		{
			name: "pipeline self-contained",
			request: &httpprotocol.Request{
				ID: "unresolved-pipeline", SelfContained: true, Method: methodGet(),
				Path: []string{unresolvedSelfContained}, Pipeline: true, Payloads: payloads,
			},
			total: 3, skipped: 3,
		},
		{
			name: "race self-contained",
			request: &httpprotocol.Request{
				ID: "unresolved-race", SelfContained: true, Method: methodGet(),
				Path: []string{"http://127.0.0.1:1/?x={{missing}}"}, Race: true, RaceNumberRequests: 2,
			},
			total: 2, skipped: 1,
		},
		{
			name: "parallel target relative",
			request: &httpprotocol.Request{
				ID: "unresolved-parallel-relative", Method: methodGet(),
				Path: []string{unresolvedTargetRelative}, Threads: 2, Payloads: payloads,
			},
			total: 3, skipped: 3,
		},
		{
			name: "pipeline target relative",
			request: &httpprotocol.Request{
				ID: "unresolved-pipeline-relative", Method: methodGet(),
				Path: []string{unresolvedTargetRelative}, Pipeline: true, Payloads: payloads,
			},
			total: 3, skipped: 3,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			progress := compileWithCache(t, test.request, newDownHostErrorsCache(false))

			events, err := executeSkippable(test.request, "http://127.0.0.1:1")

			require.NoError(t, err)
			require.Zero(t, events)
			require.Equal(t, test.total, progress.requests.Load(), "requests processed")
			require.Equal(t, test.skipped, progress.skipped.Load(), "requests skipped")
			require.Zero(t, progress.errors.Load(), "requests counted as errors")
		})
	}
}
