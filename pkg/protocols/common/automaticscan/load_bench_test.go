package automaticscan

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

func writeBenchTemplates(tb testing.TB, count int) string {
	tb.Helper()
	dir := tb.TempDir()
	tmpl := `id: bench-%d

info:
  name: bench template %d
  author: bench
  severity: info
  tags: tech-test

http:
  - method: GET
    path:
      - "{{BaseURL}}/p%d"
    matchers:
      - type: status
        status:
          - 200
`
	for i := 0; i < count; i++ {
		name := filepath.Join(dir, fmt.Sprintf("t%d.yaml", i))
		if err := os.WriteFile(name, []byte(fmt.Sprintf(tmpl, i, i, i)), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	return dir
}

func BenchmarkLoadTemplatesWithTags(b *testing.B) {
	for _, count := range []int{500} {
		b.Run(fmt.Sprintf("templates=%d", count), func(b *testing.B) {
			dir := writeBenchTemplates(b, count)

			options := testutils.DefaultOptions.Copy()
			options.Logger = &gologger.Logger{}
			options.ExecutionId = fmt.Sprintf("bench-as-%d", count)
			testutils.Init(options)

			catalog := disk.NewCatalog(config.DefaultConfig.TemplatesDirectory)
			executerOpts := testutils.NewMockExecuterOptions(options, nil)
			executerOpts.Parser = templates.NewParser()
			workflowLoader, err := workflow.NewLoader(executerOpts)
			if err != nil {
				b.Fatalf("workflow loader: %s", err)
			}
			executerOpts.WorkflowLoader = workflowLoader

			store, err := loader.New(loader.NewConfig(options, catalog, executerOpts))
			if err != nil {
				b.Fatalf("store: %s", err)
			}
			opts := Options{
				ExecuterOpts: executerOpts,
				Store:        store,
				Target:       provider.NewSimpleInputProviderWithUrls("bench", "http://127.0.0.1"),
			}

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := LoadTemplatesWithTags(opts, []string{dir}, []string{"tech-test"}, false); err != nil {
					b.Fatalf("load: %s", err)
				}
			}
		})

		b.Run(fmt.Sprintf("service-cached templates=%d", count), func(b *testing.B) {
			dir := writeBenchTemplates(b, count)
			service := newTemplateSetService(b, dir)
			if _, err := service.loadTemplatesWithTags([]string{"tech-test"}); err != nil {
				b.Fatalf("warm: %s", err)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := service.loadTemplatesWithTags([]string{"tech-test"}); err != nil {
					b.Fatalf("load: %s", err)
				}
			}
		})

		b.Run(fmt.Sprintf("load-only templates=%d", count), func(b *testing.B) {
			dir := writeBenchTemplates(b, count)

			options := testutils.DefaultOptions.Copy()
			options.Logger = &gologger.Logger{}
			options.ExecutionId = fmt.Sprintf("bench-loadonly-%d", count)
			testutils.Init(options)

			catalog := disk.NewCatalog(config.DefaultConfig.TemplatesDirectory)
			executerOpts := testutils.NewMockExecuterOptions(options, nil)
			executerOpts.Parser = templates.NewParser()
			workflowLoader, err := workflow.NewLoader(executerOpts)
			if err != nil {
				b.Fatalf("workflow loader: %s", err)
			}
			executerOpts.WorkflowLoader = workflowLoader

			store, err := loader.New(loader.NewConfig(options, catalog, executerOpts))
			if err != nil {
				b.Fatalf("store: %s", err)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := store.LoadTemplatesWithTags([]string{dir}, []string{"tech-test"}); err != nil {
					b.Fatalf("store load: %s", err)
				}
			}
		})
	}
}
