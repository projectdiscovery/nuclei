package fuzz

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A JSON number does not take an arbitrary payload. The point is not fuzzed, so
// it is counted and reported: a scan that skipped a fuzz point looks exactly like
// a scan that found nothing there.
func TestSkippedFuzzPointIsCounted(t *testing.T) {
	rule := &Rule{
		Part: component.RequestBodyComponent,
		Type: "replace",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{"abc"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{Options: &types.Options{}}))

	req, err := retryablehttp.NewRequest(http.MethodPost, "http://127.0.0.1/x", strings.NewReader(`{"port":8080,"name":"n"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	var sent []string
	input := &ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), "http://127.0.0.1/x"),
		BaseRequest: req,
		Values:      map[string]any{},
		Callback: func(gr GeneratedRequest) bool {
			raw, readErr := io.ReadAll(gr.Request.Body)
			require.NoError(t, readErr)
			sent = append(sent, string(raw))
			return true
		},
	}
	require.NoError(t, rule.Execute(input))

	require.Equal(t, int64(1), input.SkippedFuzzPoints(), "the numeric field the payload cannot be written to is counted")
	require.Len(t, sent, 1, "the field that takes the payload is still fuzzed")
	require.Contains(t, sent[0], `"name":"abc"`)
	require.Contains(t, sent[0], `"port":8080`, "the skipped field keeps its value")
}
