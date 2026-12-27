package loader

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/globalmatchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	templatesigner "github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/stretchr/testify/require"
)

const unsignedTemplate = `id: unsigned-validate

info:
  name: Unsigned validate
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200
`

// TestValidateTemplatesRejectsTemplateTheScanWouldSkip covers the two verdicts
// a single binary used to give for one unsigned template: with
// -disable-unsigned-templates a scan refuses to run it ("no templates provided
// for scan") while -validate called it valid.
func TestValidateTemplatesRejectsTemplateTheScanWouldSkip(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(unsignedTemplate), 0o600))

	store, output := newValidateStore(t, "loader-unsigned-skipped", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = true

	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "would be skipped by the scan")
	require.Contains(t, output.String(), "unsigned-validate")
}

// TestValidateTemplatesAcceptsUnsignedTemplateWithoutTheFlag keeps the check
// narrow: without -disable-unsigned-templates the scan runs the template, so
// validation passes.
func TestValidateTemplatesAcceptsUnsignedTemplateWithoutTheFlag(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(unsignedTemplate), 0o600))

	store, _ := newValidateStore(t, "loader-unsigned-allowed", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = false

	require.NoError(t, store.ValidateTemplates())
}

// TestValidateTemplatesGlobalMatchersWithDisableUnsignedTemplates ensures a
// global-matchers template (where templates.Parse returns nil, nil) does not
// panic and validates cleanly whether -disable-unsigned-templates is false or true.
func TestValidateTemplatesGlobalMatchersWithDisableUnsignedTemplates(t *testing.T) {
	globalMatchersTemplate := `id: validate-global-matchers

info:
  name: Validate Global Matchers
  author: pdteam
  severity: info

http:
  - global-matchers: true
    matchers:
      - type: word
        words:
          - validate-global-matchers
`
	templatePath := filepath.Join(t.TempDir(), "global-matchers.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(globalMatchersTemplate), 0o600))

	for _, dut := range []bool{false, true} {
		t.Run(fmt.Sprintf("dut=%v", dut), func(t *testing.T) {
			store, _ := newValidateStore(t, fmt.Sprintf("loader-global-matchers-dut-%v", dut), templatePath)
			store.config.ExecutorOptions.Options.EnableGlobalMatchersTemplates = true
			store.config.ExecutorOptions.GlobalMatchers = globalmatchers.New()
			store.config.ExecutorOptions.Options.DisableUnsignedTemplates = dut

			require.NotPanics(t, func() {
				require.NoError(t, store.ValidateTemplates())
			})
		})
	}
}

// TestValidateTemplatesAcceptsSignedTemplateWithDisableUnsignedTemplates
// verifies that a properly signed template passes validation when
// -disable-unsigned-templates is enabled.
func TestValidateTemplatesAcceptsSignedTemplateWithDisableUnsignedTemplates(t *testing.T) {
	runtimeSigner, err := templatesigner.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)

	original := templatesigner.DefaultTemplateVerifiers
	t.Cleanup(func() { templatesigner.DefaultTemplateVerifiers = original })
	require.NoError(t, templatesigner.AddSignerToDefault(runtimeSigner))

	source := `id: signed-validate

info:
  name: Signed validate
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200
`
	signature, err := runtimeSigner.Sign([]byte(source), &templates.Template{})
	require.NoError(t, err)

	templatePath := filepath.Join(t.TempDir(), "signed-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(source+"\n"+signature), 0o600))

	store, _ := newValidateStore(t, "loader-signed-allowed", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = true

	require.NoError(t, store.ValidateTemplates())
}

// TestValidateTemplatesAcceptsUnsignedWorkflowWithDisableUnsignedTemplates
// checks that an unsigned workflow passes validation with
// -disable-unsigned-templates both when passed via -w and when passed via -t.
func TestValidateTemplatesAcceptsUnsignedWorkflowWithDisableUnsignedTemplates(t *testing.T) {
	dir := t.TempDir()
	subTemplatePath := filepath.Join(dir, "sub-template.yaml")
	require.NoError(t, os.WriteFile(subTemplatePath, []byte(unsignedTemplate), 0o600))

	workflowContent := fmt.Sprintf(`id: unsigned-workflow-validate

info:
  name: Unsigned workflow validate
  author: pdteam
  severity: info

workflows:
  - template: %s
`, subTemplatePath)
	workflowPath := filepath.Join(dir, "unsigned-workflow.yaml")
	require.NoError(t, os.WriteFile(workflowPath, []byte(workflowContent), 0o600))

	t.Run("via -t", func(t *testing.T) {
		store, _ := newValidateStore(t, "loader-unsigned-workflow-t", workflowPath)
		store.config.ExecutorOptions.Options.DisableUnsignedTemplates = true

		require.NoError(t, store.ValidateTemplates())
	})

	t.Run("via -w", func(t *testing.T) {
		options := testutils.DefaultOptions.Copy()
		var output bytes.Buffer
		logger := &gologger.Logger{}
		logger.SetFormatter(formatter.NewCLI(false))
		logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
		logger.SetMaxLevel(levels.LevelDebug)
		options.Logger = logger
		options.ExecutionId = "loader-unsigned-workflow-w"
		options.Workflows = []string{workflowPath}
		options.Validate = true
		options.DisableUnsignedTemplates = true
		options.TemplateLoadingConcurrency = 1
		testutils.Init(options)
		t.Cleanup(func() {
			testutils.Cleanup(options)
		})

		catalog := disk.NewCatalog("")
		executerOpts := testutils.NewMockExecuterOptions(options, nil)
		executerOpts.Catalog = catalog
		parser := templates.NewParser()
		parser.ShouldValidate = true
		executerOpts.Parser = parser
		executerOpts.Logger = options.Logger

		workflowLoader, err := workflow.NewLoader(executerOpts)
		require.NoError(t, err)
		executerOpts.WorkflowLoader = workflowLoader

		store, err := New(NewConfig(options, catalog, executerOpts))
		require.NoError(t, err)

		require.NoError(t, store.ValidateTemplates())
	})
}

const unsignedCodeTemplate = `id: unsigned-code-validate

info:
  name: Unsigned code validate
  author: pdteam
  severity: info

code:
  - engine:
      - sh
      - -c
    source: "echo hello"
`

const unsignedJavascriptTemplate = `id: unsigned-javascript-validate

info:
  name: Unsigned javascript validate
  author: pdteam
  severity: info

javascript:
  - code: |
      let value = 1;
`

// TestValidateTemplatesWarnsOnUnsignedCodeTemplate covers a template the scan
// refuses whatever -disable-unsigned-templates says: code templates run
// arbitrary commands, so an unsigned one is always skipped. Validation says so
// and still passes, because signing is a later step and nuclei-templates
// validates its templates before they are signed.
func TestValidateTemplatesWarnsOnUnsignedCodeTemplate(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-code-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(unsignedCodeTemplate), 0o600))

	store, output := newValidateStore(t, "loader-unsigned-code", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = false

	require.NoError(t, store.ValidateTemplates(), "an unsigned template is well formed, and signing is a later step")
	require.Contains(t, output.String(), "would be skipped by the scan")
	require.Contains(t, output.String(), "unsigned-code-validate")
	require.Contains(t, output.String(), "Unsigned code template")
}

// TestValidateTemplatesWarnsOnUnsignedJavascriptTemplate covers the second gate
// the scan applies regardless of -disable-unsigned-templates: an unsigned
// javascript template exposes Go-backed modules through the runtime, so it is
// always skipped. The warning names it; the exit stays zero.
func TestValidateTemplatesWarnsOnUnsignedJavascriptTemplate(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-javascript-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(unsignedJavascriptTemplate), 0o600))

	store, output := newValidateStore(t, "loader-unsigned-javascript", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = false

	require.NoError(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "would be skipped by the scan")
	require.Contains(t, output.String(), "unsigned-javascript-validate")
	require.Contains(t, output.String(), "Unsigned javascript template")
}

const unsignedRequestSignatureTemplate = `id: unsigned-request-signature-validate

info:
  name: Unsigned request signature validate
  author: pdteam
  severity: info

signature: aws

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

// TestValidateTemplatesWarnsOnUnsignedRequestSignatureTemplate covers the third
// gate the scan applies regardless of -disable-unsigned-templates: a template
// that signs its own requests is only run when it is verified.
func TestValidateTemplatesWarnsOnUnsignedRequestSignatureTemplate(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-request-signature-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(unsignedRequestSignatureTemplate), 0o600))

	store, output := newValidateStore(t, "loader-unsigned-request-signature", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = false

	require.NoError(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "would be skipped by the scan")
	require.Contains(t, output.String(), "unsigned-request-signature-validate")
	require.Contains(t, output.String(), "signs its requests")
}

const unsignedCodeSubtemplate = `id: unsigned-code-subtemplate

info:
  name: Unsigned code subtemplate
  author: pdteam
  severity: info

code:
  - engine:
      - sh
      - -c
    source: "echo hello"
`

func writeUnsignedCodeWorkflow(t *testing.T) (string, string) {
	t.Helper()

	dir := t.TempDir()
	subPath := filepath.Join(dir, "unsigned-code-subtemplate.yaml")
	require.NoError(t, os.WriteFile(subPath, []byte(unsignedCodeSubtemplate), 0o600))

	workflow := fmt.Sprintf(`id: workflow-unsigned-code

info:
  name: Workflow unsigned code
  author: pdteam
  severity: info

workflows:
  - template: %s
`, subPath)
	workflowPath := filepath.Join(dir, "workflow.yaml")
	require.NoError(t, os.WriteFile(workflowPath, []byte(workflow), 0o600))

	return workflowPath, subPath
}

// TestValidateTemplatesWarnsOnWorkflowWithUnsignedCodeSubtemplate covers a
// workflow whose only step a scan drops: validation used to report it valid
// without a word, so a CI gate passed on a workflow that runs nothing. It now
// names the dropped step, and passes like -validate does for the same template
// named directly.
func TestValidateTemplatesWarnsOnWorkflowWithUnsignedCodeSubtemplate(t *testing.T) {
	workflowPath, subPath := writeUnsignedCodeWorkflow(t)

	store, output := newValidateStore(t, "loader-workflow-unsigned-code", workflowPath)

	require.NoError(t, store.ValidateTemplates(), "a dropped step is a warning, as it is for a template named directly")
	require.Contains(t, output.String(), subPath)
	require.Contains(t, output.String(), "unsigned code template")
	require.Contains(t, output.String(), "would skip")
}

// TestScanStillRunsWorkflowWithUnsignedCodeSubtemplate keeps the change to
// validation: a scan drops the step and carries on instead of failing, so the
// workflow still loads.
func TestScanStillRunsWorkflowWithUnsignedCodeSubtemplate(t *testing.T) {
	workflowPath, _ := writeUnsignedCodeWorkflow(t)

	store, _ := newValidateStore(t, "loader-workflow-unsigned-code-scan", workflowPath)
	store.config.ExecutorOptions.Options.Validate = false

	loaded := store.LoadWorkflows([]string{workflowPath})
	require.Len(t, loaded, 1, "a scan still loads the workflow rather than failing on the dropped step")
	require.Len(t, loaded[0].Workflows, 1)
	require.Empty(t, loaded[0].Workflows[0].Executers, "the unverified code step is still dropped")
}

const nestedBaseTemplate = `id: nested-base

info:
  name: Nested base
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

// TestValidateTemplatesWarnsOnNestedUnsignedCodeSubtemplate covers the usual
// workflow shape: the unsigned code template is named by a step nested under
// another step, which a scan drops without a word.
func TestValidateTemplatesWarnsOnNestedUnsignedCodeSubtemplate(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	require.NoError(t, os.WriteFile(base, []byte(nestedBaseTemplate), 0o600))
	subPath := filepath.Join(dir, "unsigned-code-subtemplate.yaml")
	require.NoError(t, os.WriteFile(subPath, []byte(unsignedCodeSubtemplate), 0o600))

	workflowPath := filepath.Join(dir, "nested.yaml")
	require.NoError(t, os.WriteFile(workflowPath, []byte(fmt.Sprintf(`id: workflow-nested-unsigned-code

info:
  name: Workflow nested unsigned code
  author: pdteam
  severity: info

workflows:
  - template: %s
    subtemplates:
      - template: %s
`, base, subPath)), 0o600))

	store, output := newValidateStore(t, "loader-workflow-nested-unsigned-code", workflowPath)

	require.NoError(t, store.ValidateTemplates())
	require.Contains(t, output.String(), subPath)
	require.Contains(t, output.String(), "unsigned code template")
}

// TestValidateTemplatesRejectsUnreadableDirectory covers the gate: a template
// tree that could not be read completely must not validate, or a CI run passes
// while silently skipping everything under the unreadable directory.
func TestValidateTemplatesRejectsUnreadableDirectory(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "unsigned-validate.yaml"), []byte(unsignedTemplate), 0o600))

	locked := filepath.Join(dir, "locked")
	require.NoError(t, os.MkdirAll(locked, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(locked, "hidden.yaml"), []byte(unsignedTemplate), 0o600))
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() {
		_ = os.Chmod(locked, 0o755)
	})
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("directory permissions are not enforced for this user")
	}

	store, output := newValidateStore(t, "loader-unreadable-directory", dir)
	require.Error(t, store.ValidateTemplates(), "a tree that could not be read is not valid")
	require.Contains(t, output.String(), "Could not find template")
}
