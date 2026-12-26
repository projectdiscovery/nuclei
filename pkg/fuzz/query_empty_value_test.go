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
	"github.com/projectdiscovery/retryablehttp-go"
)

// queryFuzzURLs runs a single-payload replace rule over the query part of rawURL
// and returns the URLs of the generated requests.
func queryFuzzURLs(t *testing.T, rawURL, payload string) []string {
	t.Helper()
	templateVars := variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	rule := &Rule{
		Part: "query",
		Type: "replace",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{payload}},
	}
	require.NoError(t, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables: templateVars,
		Constants: map[string]interface{}{},
		Options:   &types.Options{},
	}))

	req, err := retryablehttp.NewRequest("GET", rawURL, nil)
	require.NoError(t, err)

	var urls []string
	err = rule.Execute(&ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), rawURL),
		BaseRequest: req,
		Values:      map[string]interface{}{},
		Callback: func(gr GeneratedRequest) bool {
			urls = append(urls, gr.Request.String())
			return true
		},
	})
	require.NoError(t, err)
	return urls
}

// TestQueryFuzzKeepsEmptyParameterValues covers a parameter with an empty value
// next to the one being fuzzed. The form encoder wrote it as a bare key, so
// fuzzing "a" turned "?a=1&a=2&b=" into "?a=FUZZ1&a=2&b": a parameter the rule
// never touched lost its "=", and the request sent was not the one the template
// described.
func TestQueryFuzzKeepsEmptyParameterValues(t *testing.T) {
	urls := queryFuzzURLs(t, "http://127.0.0.1/p?a=1&a=2&b=", "FUZZ1")
	require.Len(t, urls, 3)
	for _, u := range urls {
		require.Contains(t, u, "b=", "an empty parameter value keeps its equals sign: %s", u)
	}
	require.Contains(t, urls, "http://127.0.0.1/p?a=FUZZ1&a=2&b=")
	require.Contains(t, urls, "http://127.0.0.1/p?a=1&a=2&b=FUZZ1")
}

// TestQueryFuzzKeepsBareParameters covers the other side of the same encoder:
// a parameter written without an "=" has to stay bare. Writing both cases with
// an "=" would turn "?a=1&flag" into "?a=FUZZ1&flag=".
func TestQueryFuzzKeepsBareParameters(t *testing.T) {
	urls := queryFuzzURLs(t, "http://127.0.0.1/p?a=1&flag", "FUZZ1")
	sort.Strings(urls)
	require.Equal(t, []string{
		"http://127.0.0.1/p?a=1&flag=FUZZ1",
		"http://127.0.0.1/p?a=FUZZ1&flag",
	}, urls, "the bare parameter stays bare when another parameter is fuzzed")
}

// TestFormEncodeKeepsEmptyValues covers the encoder through the query path; a
// form body goes through the same encoder.
func TestFormEncodeKeepsEmptyValues(t *testing.T) {
	urls := queryFuzzURLs(t, "http://127.0.0.1/p?keep=&flag&fuzz=1", "FUZZ1")
	sort.Strings(urls)
	require.Equal(t, []string{
		"http://127.0.0.1/p?keep=&flag&fuzz=FUZZ1",
		"http://127.0.0.1/p?keep=&flag=FUZZ1&fuzz=1",
		"http://127.0.0.1/p?keep=FUZZ1&flag&fuzz=1",
	}, urls, "an empty value keeps its equals sign and a bare parameter stays bare")
}

// TestQueryFuzzKeepsRepeatedBareParameters covers the bare marker of a repeated
// parameter: "flag=&flag" writes one empty value and one bare parameter, and
// fuzzing another parameter has to leave both as they were. The marker is per
// occurrence, not per name.
func TestQueryFuzzKeepsRepeatedBareParameters(t *testing.T) {
	urls := queryFuzzURLs(t, "http://127.0.0.1/p?a=1&flag=&flag", "FUZZ1")
	sort.Strings(urls)
	require.Equal(t, []string{
		"http://127.0.0.1/p?a=1&flag=&flag=FUZZ1",
		"http://127.0.0.1/p?a=1&flag=FUZZ1&flag",
		"http://127.0.0.1/p?a=FUZZ1&flag=&flag",
	}, urls, "each occurrence keeps the form it was written in")

	// the reverse order has to hold too: the bare one first, the empty value
	// second
	urls = queryFuzzURLs(t, "http://127.0.0.1/p?a=1&flag&flag=", "FUZZ1")
	sort.Strings(urls)
	require.Equal(t, []string{
		"http://127.0.0.1/p?a=1&flag&flag=FUZZ1",
		"http://127.0.0.1/p?a=1&flag=FUZZ1&flag=",
		"http://127.0.0.1/p?a=FUZZ1&flag&flag=",
	}, urls, "each occurrence keeps the form it was written in, in either order")
}

// TestFormEncodeKeepsAnEmptySegmentAndARawKey covers the two shapes the raw
// query keeps and the encoder must not invent an equals sign for: the empty
// segment of "x=1&&b=2", and a key written with a percent escape.
func TestFormEncodeKeepsAnEmptySegmentAndARawKey(t *testing.T) {
	urls := queryFuzzURLs(t, "http://127.0.0.1/p?x=1&&b=2", "FUZZ1")
	sort.Strings(urls)
	require.Equal(t, []string{
		"http://127.0.0.1/p?x=1&&b=FUZZ1",
		"http://127.0.0.1/p?x=FUZZ1&&b=2",
	}, urls, "the empty segment stays empty")

	urls = queryFuzzURLs(t, "http://127.0.0.1/p?x=1&%66lag", "FUZZ1")
	sort.Strings(urls)
	require.Equal(t, []string{
		"http://127.0.0.1/p?x=1&%66lag=FUZZ1",
		"http://127.0.0.1/p?x=FUZZ1&%66lag",
	}, urls, "a bare key written with an escape stays bare")
}
