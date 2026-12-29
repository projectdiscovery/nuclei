package templates

import (
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec"
)

// A cluster sends one request and matches every member's operators against that
// request's event, then builds each member's result from the event directly. The
// curl command is a reporting field read when a result is built, and the
// request's own callback only runs for the operators it owns, which are the
// first member's. So a later member that matches has to find the command in the
// event already.
func TestClusterKeepsCurlCommandWhenALaterMemberMatches(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	ts := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		_, _ = io.WriteString(w, "BODY-SECOND")
	}))
	t.Cleanup(ts.Close)

	var mu sync.Mutex
	var results []*output.ResultEvent
	writer := testutils.NewMockOutputWriter(options.OmitTemplate)
	writer.WriteCallback = func(event *output.ResultEvent) {
		mu.Lock()
		results = append(results, event)
		mu.Unlock()
	}

	info := model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "cluster-curl-command"}
	newTemplate := func(id, word string) *Template {
		execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: id, Info: info})
		execOpts.Output = writer

		req := &http.Request{
			Method: http.HTTPMethodTypeHolder{MethodType: http.HTTPGet},
			Path:   []string{"{{BaseURL}}/same"},
			Operators: operators.Operators{Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{word},
			}}},
		}
		require.NoError(t, req.Compile(execOpts))

		executer, err := tmplexec.NewTemplateExecuter([]protocols.Request{req}, execOpts)
		require.NoError(t, err)
		require.NoError(t, executer.Compile())

		return &Template{ID: id, Info: info, RequestsHTTP: []*http.Request{req}, Executer: executer, Options: execOpts}
	}

	first := newTemplate("curl-first", "BODY-FIRST")
	second := newTemplate("curl-second", "BODY-SECOND")

	callerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "caller", Info: info})
	// the cluster runs as the caller's executer, so its results are written there
	callerOpts.Output = writer
	final, clustered, _ := ClusterTemplates([]*Template{first, second}, callerOpts)
	require.Equal(t, 2, clustered, "the two templates send the same request and must cluster")
	require.Len(t, final, 1, "the cluster runs as one executer")

	in := contextargs.NewWithInput(t.Context(), ts.URL)
	_, err := final[0].Executer.Execute(scan.NewScanContext(t.Context(), in))
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, results, 1, "only the second member matches")
	require.NotEmpty(t, results[0].CURLCommand,
		"a member that is not the request's own template still has to report its curl command")
}
