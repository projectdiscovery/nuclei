package loader

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// TestUnresolvedPathOptionsAreReported pins that a -include-templates or
// -exclude-templates path the catalog cannot resolve is reported. Both options
// name a path the user asked for: with a missing include the scan runs its
// normal selection instead of the explicit set, and with a missing exclude the
// template the user meant to leave out still runs. The index filter used to
// throw the resolution errors away, so either mistake was silent.
func TestUnresolvedPathOptionsAreReported(t *testing.T) {
	for _, option := range []string{"include", "exclude"} {
		t.Run(option, func(t *testing.T) {
			dir := t.TempDir()
			missing := filepath.Join(dir, "nope.yaml")

			var outputBuffer bytes.Buffer
			logger := &gologger.Logger{}
			logger.SetFormatter(formatter.NewCLI(false))
			logger.SetWriter(&utils.CaptureWriter{Buffer: &outputBuffer})
			logger.SetMaxLevel(levels.LevelDebug)

			options := testutils.DefaultOptions.Copy()
			options.Logger = logger
			options.ExecutionId = "loader-unresolved-" + option
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			executerOpts := testutils.NewMockExecuterOptions(options, nil)
			executerOpts.Logger = logger
			executerOpts.Parser = templates.NewParser()
			catalog := disk.NewCatalog(dir)
			executerOpts.Catalog = catalog

			config := &Config{
				Templates:       []string{dir},
				Logger:          logger,
				Catalog:         catalog,
				ExecutorOptions: executerOpts,
			}
			if option == "include" {
				config.IncludeTemplates = []string{missing}
			} else {
				config.ExcludeTemplates = []string{missing}
			}

			if _, err := New(config); err != nil {
				t.Fatalf("could not build the store: %v", err)
			}

			logged := outputBuffer.String()
			if !strings.Contains(logged, missing) {
				t.Fatalf("a missing -%s-templates path was not reported; loader output: %q", option, logged)
			}
		})
	}
}

// TestUnresolvedPathOptionsDoNotNeedALogger pins that a store built without a
// logger still reports a path it cannot resolve. The SDK builds a store that way,
// and the first version of this change dereferenced the nil logger and panicked
// inside lib's tests.
func TestUnresolvedPathOptionsDoNotNeedALogger(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.yaml")

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "loader-unresolved-no-logger"
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Parser = templates.NewParser()
	catalog := disk.NewCatalog(dir)
	executerOpts.Catalog = catalog

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a store without a logger panicked on an unresolved path: %v", r)
		}
	}()

	if _, err := New(&Config{
		Templates:        []string{dir},
		IncludeTemplates: []string{missing},
		ExcludeTemplates: []string{missing},
		Catalog:          catalog,
		ExecutorOptions:  executerOpts,
	}); err != nil {
		t.Fatalf("could not build the store: %v", err)
	}
}
