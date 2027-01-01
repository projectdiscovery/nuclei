package fuzz

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
)

// TestRequestPartKeepsBody covers a rule that fuzzes the body together with
// other parts: a request that fuzzes the query, path, a header or a cookie must
// still carry the original body. The body component replaced the body with a
// reader that could be read once and that all those requests shared, so only
// the first of them was sent with a body.
func TestRequestPartKeepsBody(t *testing.T) {
	t.Run("each body read to the end", func(t *testing.T) {
		fuzzRequestPart(t, 1<<10)
	})

	t.Run("each body read in part", func(t *testing.T) {
		// A server may answer before it has read the whole body.
		fuzzRequestPart(t, 5)
	})
}

// fuzzRequestPart reads up to limit bytes of the body of every request that a
// `part: request` rule makes, and checks them.
func fuzzRequestPart(t *testing.T, limit int) {
	t.Helper()
	const body = `{"name":"x"}`

	rule := &Rule{
		Part: "request",
		Type: "postfix",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{"FUZZ"}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables: variables.Variable{
			InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
		},
		Constants: map[string]interface{}{},
		Options:   &types.Options{},
	}))

	const target = "http://127.0.0.1/items/7?q=1"
	// Built as RequestResponse.BuildRequest does, for requests read from the input.
	req, err := retryablehttp.NewRequest("POST", target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "a=b")
	req.Header.Set("X-Token", "t")

	seen := map[string]int{}
	err = rule.Execute(&ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), target),
		BaseRequest: req,
		Values:      map[string]interface{}{},
		Callback: func(gr GeneratedRequest) bool {
			part := gr.Component.Name()
			seen[part]++
			want := body
			if part == "body" {
				want = `{"name":"xFUZZ"}`
			}
			// Read the body the way sending the request does.
			sent, err := io.ReadAll(io.LimitReader(gr.Request.Body, int64(limit)))
			require.NoError(t, err)
			require.Equal(t, want[:min(limit, len(want))], string(sent), "body of the request fuzzing the %s", part)
			require.Equal(t, int64(len(want)), gr.Request.ContentLength)
			return true
		},
	})
	require.NoError(t, err)
	for _, part := range []string{"body", "query", "path", "header", "cookie"} {
		require.NotZero(t, seen[part], "no request fuzzed the %s", part)
	}
}
