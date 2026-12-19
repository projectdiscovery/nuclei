package templates_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/globalmatchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// setupTemplateFileSandbox returns a home directory with an empty templates
// directory, so templates and their helper files live under the user home.
func setupTemplateFileSandbox(t *testing.T) string {
	t.Helper()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	templatesDir := filepath.Join(home, "nuclei-templates")
	require.NoError(t, os.MkdirAll(templatesDir, 0o755))

	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetTemplatesDir(templatesDir)
	t.Cleanup(func() {
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	return home
}

func writeFileHelperTemplate(t *testing.T, dir, id, body, helper string) string {
	t.Helper()

	require.NoError(t, os.MkdirAll(dir, 0o755))
	if helper != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "helper.txt"), []byte(helper), 0o600))
	}
	templatePath := filepath.Join(dir, id+".yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(body), 0o600))
	return templatePath
}

func TestClusterExecuterEvaluatesFileHelperInMemberSandbox(t *testing.T) {
	home := setupTemplateFileSandbox(t)

	firstPath := writeFileHelperTemplate(t, filepath.Join(home, "custom-cluster-a"), "file-helper-cluster-a", `id: file-helper-cluster-a

info:
  name: File Helper Cluster A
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
`, "cluster-a")
	secondPath := writeFileHelperTemplate(t, filepath.Join(home, "custom-cluster-b"), "file-helper-cluster-b", `id: file-helper-cluster-b

info:
  name: File Helper Cluster B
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
`, "cluster-b")

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	parser := templates.NewParser()
	parse := func(path string) *templates.Template {
		executerOptions := testutils.NewMockExecuterOptions(options, nil)
		executerOptions.Parser = parser
		template, err := templates.Parse(path, nil, executerOptions)
		require.NoError(t, err)
		require.NotNil(t, template)
		return template
	}
	first := parse(firstPath)
	second := parse(secondPath)

	clustered, count, _ := templates.ClusterTemplates([]*templates.Template{first, second}, first.Options)
	require.Equal(t, 2, count, "the two templates should cluster")
	require.Len(t, clustered, 1)

	for _, item := range []struct {
		body     string
		expected string
	}{
		{body: "cluster-a", expected: "file-helper-cluster-a"},
		{body: "cluster-b", expected: "file-helper-cluster-b"},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, item.body)
		}))
		t.Cleanup(server.Close)

		input := contextargs.NewWithInput(context.Background(), server.URL)
		results, err := clustered[0].Executer.ExecuteWithResults(scan.NewScanContext(context.Background(), input))
		require.NoError(t, err)
		require.Len(t, results, 1, "body %q should match only its member", item.body)
		require.Equal(t, item.expected, results[0].TemplateID)
	}
}

func TestGlobalMatcherEvaluatesFileHelperInOwnSandbox(t *testing.T) {
	home := setupTemplateFileSandbox(t)

	originPath := writeFileHelperTemplate(t, filepath.Join(home, "custom-origin"), "file-helper-origin", `id: file-helper-origin

info:
  name: File Helper Origin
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
          - "never-matches"
`, "origin-helper")
	globalPath := writeFileHelperTemplate(t, filepath.Join(home, "custom-global"), "file-helper-global", `id: file-helper-global

info:
  name: File Helper Global
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - '{{BaseURL}}'
    global-matchers: true
    matchers:
      - type: dsl
        dsl:
          - 'body == file("helper.txt")'
`, "global-helper")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "global-helper")
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.EnableGlobalMatchersTemplates = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	parser := templates.NewParser()
	globalOptions := testutils.NewMockExecuterOptions(options, nil)
	globalOptions.Parser = parser
	globalOptions.GlobalMatchers = globalmatchers.New()
	global, err := templates.Parse(globalPath, nil, globalOptions)
	require.NoError(t, err)
	require.Nil(t, global, "global matcher templates are registered in the storage")

	originOptions := testutils.NewMockExecuterOptions(options, nil)
	originOptions.Parser = parser
	originOptions.GlobalMatchers = globalOptions.GlobalMatchers
	origin, err := templates.Parse(originPath, nil, originOptions)
	require.NoError(t, err)
	require.NotNil(t, origin)

	var matchedGlobal bool
	input := contextargs.NewWithInput(context.Background(), server.URL)
	scanCtx := scan.NewScanContext(context.Background(), input)
	scanCtx.OnResult = func(event *output.InternalWrappedEvent) {
		if event == nil || event.OperatorsResult == nil || !event.OperatorsResult.Matched {
			return
		}
		if event.InternalEvent["template-id"] == "file-helper-global" {
			matchedGlobal = true
		}
	}
	_, err = origin.Executer.ExecuteWithResults(scanCtx)
	require.NoError(t, err)
	require.True(t, matchedGlobal, "global matcher must read its own template's file")
}
