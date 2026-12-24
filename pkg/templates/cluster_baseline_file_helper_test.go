package templates_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/baseline"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// A non-leader member with its own template path and a file() matcher that
// fires on the catch-all body must be replayed in its own sandbox: replaying it
// with the leader's functions resolves file() against the leader's directory,
// misses, and leaves the member at its full score on a catch-all host.
func TestClusterBaselineReplaysFileHelperInMemberSandbox(t *testing.T) {
	const catchAllBody = "catch-all banner"

	home := setupTemplateFileSandbox(t)

	// The leader has no helper.txt, so file("helper.txt") only resolves from
	// the member's own directory.
	leaderPath := writeFileHelperTemplate(t, filepath.Join(home, "custom-baseline-leader"), "baseline-leader", `id: baseline-leader

info:
  name: Baseline Leader
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - '{{BaseURL}}'
    matchers:
      - type: word
        part: body
        words:
          - "never-in-the-body"
`, "")
	memberPath := writeFileHelperTemplate(t, filepath.Join(home, "custom-baseline-member"), "baseline-member", `id: baseline-member

info:
  name: Baseline Member
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - '{{BaseURL}}'
    matchers:
      - type: dsl
        dsl:
          - 'body == file("helper.txt")'
`, catchAllBody)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, catchAllBody)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	cache := baseline.New()
	parser := templates.NewParser()
	parse := func(path string) *templates.Template {
		executerOptions := testutils.NewMockExecuterOptions(options, nil)
		executerOptions.Parser = parser
		executerOptions.BaselineCache = cache
		template, err := templates.Parse(path, nil, executerOptions)
		require.NoError(t, err)
		require.NotNil(t, template)
		return template
	}
	leader := parse(leaderPath)
	member := parse(memberPath)

	var written []*output.ResultEvent
	leader.Options.Output.(*testutils.MockOutputWriter).WriteCallback = func(event *output.ResultEvent) {
		written = append(written, event)
	}

	clustered, count, _ := templates.ClusterTemplates([]*templates.Template{leader, member}, leader.Options)
	require.Equal(t, 2, count, "the two templates should cluster")
	require.Len(t, clustered, 1)

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := clustered[0].Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)

	require.Len(t, written, 1, "only the member matches the catch-all body")
	event := written[0]
	require.Equal(t, "baseline-member", event.TemplateID)
	require.Equal(t, operators.ConfidenceLow, event.Confidence, "the member's file() matcher also fires on the baseline")
	require.Equal(t, operators.ConfidenceCatchAll, event.ConfidenceScore)
}
