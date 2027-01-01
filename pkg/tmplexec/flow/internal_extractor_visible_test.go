package flow_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/julienschmidt/httprouter"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// An internal extractor passes its value to the next request of a flow even
// when the same request also has a regular extractor that extracts, and the
// regular extractor is still reported.
func TestFlowInternalExtractorNextToVisibleExtractor(t *testing.T) {
	setup()

	var gotToken string
	router := httprouter.New()
	router.GET("/first", func(w http.ResponseWriter, _ *http.Request, _ httprouter.Params) {
		_, _ = fmt.Fprint(w, "token=abc123 version=1.2.3")
	})
	router.GET("/second", func(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {
		gotToken = r.URL.Query().Get("token")
		if gotToken == "abc123" {
			_, _ = fmt.Fprint(w, "token-accepted")
			return
		}
		_, _ = fmt.Fprint(w, "token-rejected")
	})
	ts := httptest.NewServer(router)
	defer ts.Close()

	tmpl, err := templates.Parse("testcases/flow-internal-with-visible-extractor.yaml", nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), ts.URL))
	ctx.OnResult = func(*output.InternalWrappedEvent) {}
	results, err := tmpl.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err)

	require.Equal(t, "abc123", gotToken, "http(2) did not receive the internal extractor value")

	var matched bool
	var version []string
	for _, r := range results {
		if r.MatcherStatus {
			matched = true
		}
		if r.ExtractorName == "version" {
			version = r.ExtractedResults
		}
	}
	require.True(t, matched, "http(2) should match with the extracted token")
	require.Equal(t, []string{"1.2.3"}, version, "the regular extractor of http(1) should still be reported")
}
