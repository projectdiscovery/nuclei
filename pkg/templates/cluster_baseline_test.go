package templates

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/baseline"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
)

func TestClusterBaselineEvaluatedPerMember(t *testing.T) {
	const (
		rootBody     = "specific-token catch-all banner"
		baselineBody = "catch-all banner"
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, rootBody)
			return
		}
		_, _ = io.WriteString(w, baselineBody)
	}))
	t.Cleanup(ts.Close)

	for _, leaderIsCatchAll := range []bool{false, true} {
		name := "leader specific"
		if leaderIsCatchAll {
			name = "leader catch-all"
		}
		t.Run(name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			testutils.Init(options)
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID:   "cluster-baseline",
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "cluster"},
			})
			executerOpts.BaselineCache = baseline.New()

			info := model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "cluster"}
			newTemplate := func(id, word string) *Template {
				request := &httpprotocol.Request{
					Method: httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPGet},
					Path:   []string{"{{BaseURL}}"},
					Operators: operators.Operators{Matchers: []*matchers.Matcher{{
						Part:  "body",
						Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
						Words: []string{word},
					}}},
				}
				require.NoError(t, request.Compile(executerOpts))
				template := &Template{ID: id, Info: info, RequestsHTTP: []*httpprotocol.Request{request}}
				template.Options = executerOpts
				return template
			}

			specific := newTemplate("specific", "specific-token")
			catchAll := newTemplate("catch-all", "catch-all banner")
			members := []*Template{catchAll, specific}
			if !leaderIsCatchAll {
				members = []*Template{specific, catchAll}
			}

			var written []*output.ResultEvent
			executerOpts.Output.(*testutils.MockOutputWriter).WriteCallback = func(event *output.ResultEvent) {
				written = append(written, event)
			}

			final, count, _ := ClusterTemplates(members, executerOpts)
			require.Equal(t, 2, count)
			require.Len(t, final, 1)

			input := contextargs.NewWithInput(context.Background(), ts.URL)
			matched, err := final[0].Executer.Execute(scan.NewScanContext(context.Background(), input))
			require.NoError(t, err)
			require.True(t, matched)

			byID := make(map[string]*output.ResultEvent, len(written))
			for _, event := range written {
				byID[event.TemplateID] = event
			}
			specificEvent := byID["specific"]
			catchAllEvent := byID["catch-all"]
			require.NotNil(t, specificEvent)
			require.NotNil(t, catchAllEvent)
			require.Equal(t, operators.ConfidenceMedium, specificEvent.Confidence, "a member whose own matchers miss the baseline must not be clamped")
			require.Equal(t, 60, specificEvent.ConfidenceScore)
			require.Equal(t, operators.ConfidenceLow, catchAllEvent.Confidence, "a member whose own matchers hit the baseline must be clamped")
			require.Equal(t, operators.ConfidenceCatchAll, catchAllEvent.ConfidenceScore)
		})
	}
}
