package index_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// TestGetRejectsARewriteThatKeepsSizeAndModTime pins that a template rewritten
// in place at the same size with its modification time restored - what rsync -t,
// tar with stored mtimes or cp -p leave behind - does not keep serving the
// metadata of the file it replaced. Size and modification time cannot tell the
// two files apart; the inode change time can, where the platform has one.
func TestGetRejectsARewriteThatKeepsSizeAndModTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.yaml")

	oldBody := `id: stale
info:
  name: stale
  author: pdteam
  severity: info
  tags: oldtag
http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
`
	newBody := `id: stale
info:
  name: stale
  author: pdteam
  severity: info
  tags: newtag
http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
`
	if len(oldBody) != len(newBody) {
		t.Fatalf("the two bodies must be the same size, got %d and %d", len(oldBody), len(newBody))
	}
	if err := os.WriteFile(path, []byte(oldBody), 0o644); err != nil {
		t.Fatalf("could not write the template: %v", err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatalf("could not stat the template: %v", err)
	}

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Parser = templates.NewParser()
	executerOpts.Catalog = disk.NewCatalog(dir)

	tpl, err := templates.Parse(path, nil, executerOpts)
	if err != nil {
		t.Fatalf("could not parse the template: %v", err)
	}

	idx, err := index.NewIndex(t.TempDir())
	if err != nil {
		t.Fatalf("could not build the index: %v", err)
	}
	stored, cached := idx.SetFromTemplate(path, tpl)
	if !cached {
		t.Fatalf("the entry was not cached, so the test cannot measure freshness")
	}
	if stored.ChangeTime.IsZero() {
		t.Skip("this platform exposes no change time, so size and modification time are all there is")
	}

	if err := os.WriteFile(path, []byte(newBody), 0o644); err != nil {
		t.Fatalf("could not rewrite the template: %v", err)
	}
	if err := os.Chtimes(path, original.ModTime(), original.ModTime()); err != nil {
		t.Fatalf("could not restore the modification time: %v", err)
	}

	metadata, found := idx.Get(path)
	if !found {
		return
	}
	t.Fatalf("the index kept serving the replaced entry: tags=%v, while the file now declares tags=[newtag]", metadata.Tags)
}
