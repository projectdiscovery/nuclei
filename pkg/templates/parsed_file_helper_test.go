package templates_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

func TestParsedTemplateRunsFileHelperInRequestAndMatcher(t *testing.T) {
	home := setupTemplateFileSandbox(t)

	templatePath := writeFileHelperTemplate(t, filepath.Join(home, "custom-parsed"), "file-helper-parsed", `id: file-helper-parsed

info:
  name: File Helper Parsed
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - '{{BaseURL}}/{{file("helper.txt")}}'
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 && body == file("helper.txt")'
`, "parsed-helper")

	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = io.WriteString(w, "parsed-helper")
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOptions := testutils.NewMockExecuterOptions(options, nil)
	executerOptions.Parser = templates.NewParser()
	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.NoError(t, err)
	require.NotNil(t, template)

	input := contextargs.NewWithInput(context.Background(), server.URL)
	results, err := template.Executer.ExecuteWithResults(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, "file-helper-parsed", results[0].TemplateID)
	require.Equal(t, "/parsed-helper", gotPath)
}
