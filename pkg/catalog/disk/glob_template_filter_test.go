package disk

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// TestGlobSkipsNonTemplateFiles pins that a wildcard path selects the same
// files a directory walk does. The walk applies config.IsTemplateWithRoot, so a
// directory of templates that also holds a README or a payload file loads only
// its templates. A glob used to append every file it matched, so the same
// directory given as "dir/*" also selected README.md and anything else that is
// not a template, which the loader then tried to parse as one.
func TestGlobSkipsNonTemplateFiles(t *testing.T) {
	dir := t.TempDir()

	for _, name := range []string{"a.yaml", "README.md", "payload.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("id: x\n"), 0o644); err != nil {
			t.Fatalf("could not write %s: %v", name, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o755); err != nil {
		t.Fatalf("could not create the nested directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nested", "c.yaml"), []byte("id: y\n"), 0o644); err != nil {
		t.Fatalf("could not write the nested template: %v", err)
	}

	catalog := NewCatalog(dir)

	walked, err := catalog.GetTemplatePath(dir)
	if err != nil {
		t.Fatalf("directory walk failed: %v", err)
	}
	globbed, err := catalog.GetTemplatePath(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatalf("glob failed: %v", err)
	}

	names := func(paths []string) []string {
		out := make([]string, 0, len(paths))
		for _, p := range paths {
			rel, relErr := filepath.Rel(dir, p)
			if relErr != nil {
				rel = p
			}
			out = append(out, filepath.ToSlash(rel))
		}
		sort.Strings(out)
		return out
	}

	walkedNames := names(walked)
	globbedNames := names(globbed)

	if len(walkedNames) != len(globbedNames) {
		t.Fatalf("a glob selects %v and the directory walk selects %v: a wildcard must select the templates the walk selects", globbedNames, walkedNames)
	}
	for i := range walkedNames {
		if walkedNames[i] != globbedNames[i] {
			t.Fatalf("a glob selects %v and the directory walk selects %v: a wildcard must select the templates the walk selects", globbedNames, walkedNames)
		}
	}
}
