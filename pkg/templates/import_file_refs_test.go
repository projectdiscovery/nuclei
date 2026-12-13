package templates_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const relativeImportTemplate = `id: relative-import

info:
  name: Relative Import
  author: pdteam
  severity: info

javascript:
  - code: helper.js
    args:
      BaseURL: "{{BaseURL}}"
`

// importFixture writes a template that imports helper.js by a reference
// relative to its own directory, and returns the template path and the helper
// path. The fixture lives inside the home directory, which is where the
// sandbox allows a template to load a helper file next to itself.
func importFixture(t *testing.T, source string) (string, string) {
	t.Helper()

	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)

	dir := filepath.Join(homeDir, "templates")
	require.NoError(t, os.MkdirAll(dir, 0o755))

	helperPath := filepath.Join(dir, "helper.js")
	require.NoError(t, os.WriteFile(helperPath, []byte(`Export("imported-code")`), 0o600))

	templatePath := filepath.Join(dir, "relative-import.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(source), 0o600))

	return templatePath, helperPath
}

// runFromAnotherDirectory makes the test run from a directory that holds no
// part of the fixture, so a reference resolved against the working directory
// cannot find it.
func runFromAnotherDirectory(t *testing.T) {
	t.Helper()

	workingDir, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(t.TempDir()))
	t.Cleanup(func() {
		_ = os.Chdir(workingDir)
	})
}

func TestParseResolvesHelperImportRelativeToTemplateDirectory(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	templatePath, _ := importFixture(t, relativeImportTemplate)
	runFromAnotherDirectory(t)

	executerOptions := testutils.NewMockExecuterOptions(options, nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(filepath.Dir(templatePath))
	executerOptions.Parser = templates.NewParser()

	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.NoError(t, err)
	require.Equal(t, []string{"helper.js"}, template.GetFileImports(), "the import is the reference the template wrote")
	require.Equal(t, `Export("imported-code")`, template.RequestsJavascript[0].Code)
}

func TestParseKeepsSingleLineSnippetInline(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	source := `id: inline-snippet

info:
  name: Inline Snippet
  author: pdteam
  severity: info

javascript:
  - code: Export("inline-code")
    args:
      BaseURL: "{{BaseURL}}"
`
	templatePath, _ := importFixture(t, source)
	runFromAnotherDirectory(t)

	executerOptions := testutils.NewMockExecuterOptions(options, nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(filepath.Dir(templatePath))
	executerOptions.Parser = templates.NewParser()

	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.NoError(t, err)
	require.Empty(t, template.GetFileImports())
	require.Equal(t, `Export("inline-code")`, template.RequestsJavascript[0].Code)
}

func TestSignedHelperImportVerifiesFromAnotherWorkingDirectory(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	templatePath, helperPath := importFixture(t, relativeImportTemplate)
	signed := signTemplateForTest(t, templateSigner, relativeImportTemplate, helperPath)
	require.NoError(t, os.WriteFile(templatePath, []byte(signed), 0o600))

	runFromAnotherDirectory(t)

	parse := func() *templates.Template {
		executerOptions := testutils.NewMockExecuterOptions(options.Copy(), nil)
		executerOptions.TemplatePath = templatePath
		executerOptions.Catalog = disk.NewCatalog(filepath.Dir(templatePath))
		executerOptions.Parser = templates.NewParser()
		executerOptions.Parser = templates.NewParser()

		template, err := templates.Parse(templatePath, nil, executerOptions)
		require.NoError(t, err)

		return template
	}

	// The signature covers the template and the imported file, so the verdict
	// does not depend on the directory nuclei was started from.
	require.True(t, parse().Verified)

	// The import is part of what was signed: changing it invalidates the
	// verdict even though the template file itself is untouched.
	require.NoError(t, os.WriteFile(helperPath, []byte(`Export("tampered-code")`), 0o600))
	require.False(t, parse().Verified)
}

// A template path may be relative: the reference has to resolve against it
// without the loader prepending the template directory a second time.
func TestParseResolvesHelperImportFromRelativeTemplatePath(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	templatePath, _ := importFixture(t, relativeImportTemplate)

	workingDir, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(filepath.Dir(filepath.Dir(templatePath))))
	t.Cleanup(func() {
		_ = os.Chdir(workingDir)
	})

	relativeTemplatePath := filepath.Join("templates", filepath.Base(templatePath))
	executerOptions := testutils.NewMockExecuterOptions(options, nil)
	executerOptions.TemplatePath = relativeTemplatePath
	executerOptions.Catalog = disk.NewCatalog(filepath.Dir(relativeTemplatePath))
	executerOptions.Parser = templates.NewParser()

	template, err := templates.Parse(relativeTemplatePath, nil, executerOptions)
	require.NoError(t, err)
	require.Equal(t, []string{"helper.js"}, template.GetFileImports())
	require.Equal(t, `Export("imported-code")`, template.RequestsJavascript[0].Code)
}

// A multiprotocol template reaches the same request through its protocol list
// and through RequestsQueue. The source is resolved once, so the loaded
// contents are never read back as a reference to another file.
func TestParseResolvesEachSourceOnce(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	dir := filepath.Join(homeDir, "templates")
	require.NoError(t, os.MkdirAll(dir, 0o755))

	// The helper's contents name a file that exists next to the template, so a
	// second resolution pass would swap the code for that file's contents.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helper.sh"), []byte("id"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "id"), []byte("echo swapped-in"), 0o600))

	source := `id: resolved-once

info:
  name: Resolved Once
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"

code:
  - engine:
      - sh
      - -c
    source: helper.sh
`
	templatePath := filepath.Join(dir, "resolved-once.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(source), 0o600))

	executerOptions := testutils.NewMockExecuterOptions(options, nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(dir)
	executerOptions.Parser = templates.NewParser()

	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.NoError(t, err)
	require.Equal(t, []string{"helper.sh"}, template.GetFileImports())
	require.Equal(t, "id", template.RequestsCode[0].Source)
}

// resolveSymlinks returns the resolved form of path, or path itself when it
// cannot be resolved.
func resolveSymlinks(t *testing.T, path string) string {
	t.Helper()

	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path
	}

	return resolved
}

// The probe decides that a reference is a file; the loader still resolves the
// reference itself, so a name that also exists in the configured templates
// directory keeps loading from there.
func TestParseResolvesTheReferenceNotTheProbePath(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	templatePath, _ := importFixture(t, relativeImportTemplate)

	var handedToLoader string
	options.LoadHelperFileFunction = func(helperFile, _ string, _ catalog.Catalog) (io.ReadCloser, error) {
		handedToLoader = helperFile
		return io.NopCloser(strings.NewReader(`Export("loaded-import")`)), nil
	}

	executerOptions := testutils.NewMockExecuterOptions(options, nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(filepath.Dir(templatePath))
	executerOptions.Parser = templates.NewParser()

	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.NoError(t, err)
	require.Equal(t, "helper.js", handedToLoader, "the loader resolves the reference as written")
	require.Equal(t, `Export("loaded-import")`, template.RequestsJavascript[0].Code)
}
