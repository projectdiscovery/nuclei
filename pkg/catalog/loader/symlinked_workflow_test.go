package loader

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	wfloader "github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// TestSymlinkedWorkflowIsLoadedOnce pins that a workflow reached by its own
// name and by a symlink to it is loaded once. Templates are already kept one
// per ID by LoadTemplatesWithTags; LoadWorkflows had no such step, so the same
// workflow ran its steps twice for every target.
func TestSymlinkedWorkflowIsLoadedOnce(t *testing.T) {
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
	write("flow.yaml", `id: flow
info:
  name: flow
  author: pdteam
  severity: info
workflows:
  - template: t1.yaml
`)

	real := filepath.Join(dir, "flow.yaml")
	link := filepath.Join(dir, "flow-link.yaml")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}

	var outputBuffer bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &outputBuffer})
	logger.SetMaxLevel(levels.LevelDebug)

	options := testutils.DefaultOptions.Copy()
	options.Logger = logger
	options.ExecutionId = "loader-symlinked-workflow"
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow"})
	executerOpts.Logger = logger
	executerOpts.Catalog = disk.NewCatalog(dir)
	executerOpts.Parser = templates.NewParser()
	wfLoader, wfErr := wfloader.NewLoader(executerOpts)
	if wfErr != nil {
		t.Fatalf("could not build the workflow loader: %v", wfErr)
	}
	executerOpts.WorkflowLoader = wfLoader

	config := NewConfig(options, disk.NewCatalog(dir), executerOpts)
	config.Logger = logger
	store, err := New(config)
	if err != nil {
		t.Fatalf("could not build the store: %v", err)
	}

	workflows := store.LoadWorkflows([]string{dir})
	if len(workflows) != 1 {
		paths := make([]string, 0, len(workflows))
		for _, w := range workflows {
			paths = append(paths, w.Path)
		}
		t.Fatalf("the same workflow was loaded %d times (%v): its steps run once per target per load; loader output: %s", len(workflows), paths, outputBuffer.String())
	}
}
