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

// TestValidateTemplatesRejectsWorkflowWithUnsignedCodeSubtemplate covers a
// workflow whose only step a scan drops: validation reported it valid, so a CI
// gate passed on a workflow that runs nothing.
func TestValidateTemplatesRejectsWorkflowWithUnsignedCodeSubtemplate(t *testing.T) {
	workflowPath, subPath := writeUnsignedCodeWorkflow(t)

	store, output := newValidateStore(t, "loader-workflow-unsigned-code", workflowPath)

	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), subPath)
	require.Contains(t, output.String(), "unsigned code template")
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

// TestValidateTemplatesRejectsNestedUnsignedCodeSubtemplate covers the usual
// workflow shape: the unsigned code template is named by a step nested under
// another step, and the parser warned about that step instead of returning its
// error, so validation passed on a workflow whose nested step a scan drops.
func TestValidateTemplatesRejectsNestedUnsignedCodeSubtemplate(t *testing.T) {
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

	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), subPath)
	require.Contains(t, output.String(), "unsigned code template")
}
