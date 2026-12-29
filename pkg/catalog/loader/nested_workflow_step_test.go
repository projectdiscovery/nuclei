package loader

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	wfloader "github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// TestWorkflowStepNamingAWorkflowIsReported pins that a workflow step which
// names another workflow file is reported. A step runs templates, so the file
// it names is parsed as one, finds no request, and the step ends up with no
// executer: the scan runs nothing for that step and says nothing about it.
func TestWorkflowStepNamingAWorkflowIsReported(t *testing.T) {
	dir := t.TempDir()

	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("could not write %s: %v", name, err)
		}
	}

	write("t1.yaml", `id: t1
info:
  name: t1
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/one"
`)
	write("inner.yaml", `id: inner
info:
  name: inner
  author: pdteam
  severity: info
workflows:
  - template: t1.yaml
`)
	write("outer.yaml", `id: outer
info:
  name: outer
  author: pdteam
  severity: info
workflows:
  - template: inner.yaml
`)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "outer"})
	executerOpts.Catalog = disk.NewCatalog(dir)
	executerOpts.Parser = templates.NewParser()
	wfLoader, wfErr := wfloader.NewLoader(executerOpts)
	if wfErr != nil {
		t.Fatalf("could not build the workflow loader: %v", wfErr)
	}
	executerOpts.WorkflowLoader = wfLoader

	var output bytes.Buffer
	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	})

	store, err := New(NewConfig(options, disk.NewCatalog(dir), executerOpts))
	if err != nil {
		t.Fatalf("could not build the store: %v", err)
	}
	store.LoadWorkflows([]string{filepath.Join(dir, "outer.yaml")})

	reported := output.String()
	if !strings.Contains(reported, "inner.yaml") {
		t.Fatalf("a workflow step naming the workflow inner.yaml was not reported, so the step runs nothing and the scan says nothing; loader output:\n%s", reported)
	}
	if !strings.Contains(reported, "cannot run as a step") {
		t.Fatalf("the report does not say that a workflow cannot run as a step, so it does not name the reason the step runs nothing:\n%s", reported)
	}
}
