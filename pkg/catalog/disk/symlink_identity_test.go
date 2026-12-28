package disk

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSymlinkedTemplateIsSelectedOnce pins that a template reached both by its
// own name and by a symlink to it is selected once. The loader runs every path
// it is given, so selecting the same file twice runs its requests twice and
// reports every match twice for one target.
func TestSymlinkedTemplateIsSelectedOnce(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(real, []byte("id: real\n"), 0o644); err != nil {
		t.Fatalf("could not write the template: %v", err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}

	catalog := NewCatalog(dir)
	paths, erred := catalog.GetTemplatesPath([]string{dir})
	if len(erred) > 0 {
		t.Fatalf("could not list the templates: %v", erred)
	}

	if len(paths) != 1 {
		t.Fatalf("the same template was selected %d times (%v): a template reached by its own name and by a symlink to it must be selected once", len(paths), paths)
	}
}
