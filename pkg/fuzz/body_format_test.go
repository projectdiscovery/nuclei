package fuzz

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/retryablehttp-go"
)

// fuzzBodyOnce runs a single-payload replace rule over the body part of a
// request and returns the bodies of the generated requests, sorted.
func fuzzBodyOnce(t *testing.T, body, contentType, payload string) []string {
	t.Helper()
	templateVars := variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	rule := &Rule{
		Part: "body",
		Type: "replace",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{payload}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables: templateVars,
		Constants: map[string]interface{}{},
		Options:   &types.Options{},
	}))

	req, err := retryablehttp.NewRequest("POST", "http://127.0.0.1/echo", nil)
	require.NoError(t, err)
	httpbody.SetString(req, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	var bodies []string
	err = rule.Execute(&ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), "http://127.0.0.1/echo"),
		BaseRequest: req,
		Values:      map[string]interface{}{},
		Callback: func(gr GeneratedRequest) bool {
			generated, err := gr.Request.BodyBytes()
			require.NoError(t, err)
			bodies = append(bodies, string(generated))
			return true
		},
	})
	require.NoError(t, err)
	sort.Strings(bodies)
	return bodies
}

// TestPlainBodyIsFuzzedAsRaw covers which format a body is parsed as. A body is
// a form only when its content type says it is form encoded, or when it has no
// content type and carries a key and a value. Anything else is one raw fuzz
// point, so the payload replaces the body.
//
// Parsed as a form instead, "hello world" was the key "hello world" with an
// empty value: the payload was sent as an extra parameter and the body was
// URL-escaped, so the request carried "hello+world=FUZZ1" rather than "FUZZ1".
func TestPlainBodyIsFuzzedAsRaw(t *testing.T) {
	t.Run("text/plain body with a space", func(t *testing.T) {
		require.Equal(t, []string{"FUZZ1"}, fuzzBodyOnce(t, "hello world", "text/plain", "FUZZ1"))
	})

	t.Run("text/plain body without a content type value", func(t *testing.T) {
		require.Equal(t, []string{"FUZZ1"}, fuzzBodyOnce(t, "hello world", "", "FUZZ1"))
	})

	t.Run("text/plain body that is shaped like a form", func(t *testing.T) {
		require.Equal(t, []string{"FUZZ1"}, fuzzBodyOnce(t, "a=1&b=2", "text/plain", "FUZZ1"),
			"a content type that is not form encoded is not a form")
	})

	t.Run("form encoded body keeps one point per parameter", func(t *testing.T) {
		require.Equal(t, []string{"a=1&b=FUZZ1", "a=FUZZ1&b=2"},
			fuzzBodyOnce(t, "a=1&b=2", "application/x-www-form-urlencoded", "FUZZ1"))
	})

	t.Run("body with no content type keeps its form points when it has one", func(t *testing.T) {
		require.Equal(t, []string{"a=1&b=FUZZ1", "a=FUZZ1&b=2"},
			fuzzBodyOnce(t, "a=1&b=2", "", "FUZZ1"))
	})
}
