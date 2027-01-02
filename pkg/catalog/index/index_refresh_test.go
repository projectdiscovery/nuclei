package index

import (
	"os"
	"path/filepath"
	"testing"
)

// Get must not serve metadata for a file that was rewritten with the same
// modification time. Unpacking an archive, restoring a backup and copying with
// preserved timestamps all produce that shape, and the old tags and severity
// would then be filtered and served. Size is the cheap second signal: the
// rewritten body below is longer than the original.
func TestGetRejectsRewrittenFileWithSameModTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.yaml")
	if err := os.WriteFile(path, []byte("id: first\ninfo:\n  severity: info\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mtime := info.ModTime()

	idx, err := NewIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	idx.Set(path, &Metadata{ID: "first", FilePath: path, Severity: "info", ModTime: mtime})

	if _, found := idx.Get(path); !found {
		t.Fatal("freshly cached metadata was rejected")
	}

	rewritten := "id: second\ninfo:\n  severity: critical\n  description: a longer body\n"
	if err := os.WriteFile(path, []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}

	if stale, found := idx.Get(path); found {
		t.Fatalf("stale metadata served for a rewritten template: %+v", stale)
	}
}

// Set must report the metadata it stored, not the entry it replaced: callers
// filter with the returned value right after caching it, so returning the
// previous entry filters a re-parsed template on its old id and severity.
func TestSetReturnsTheStoredMetadata(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.yaml")
	if err := os.WriteFile(path, []byte("id: old\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	idx, err := NewIndex(dir)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := idx.Set(path, &Metadata{ID: "old", FilePath: path, Severity: "info", ModTime: info.ModTime()}); !ok {
		t.Fatal("first Set did not cache the entry")
	}

	stored, ok := idx.Set(path, &Metadata{ID: "new", FilePath: path, Severity: "critical", ModTime: info.ModTime()})
	if !ok {
		t.Fatal("replacing an entry reported it as not cached")
	}
	if stored.ID != "new" || stored.Severity != "critical" {
		t.Fatalf("Set returned the replaced entry: %+v", stored)
	}

	cached, found := idx.Get(path)
	if !found || cached.ID != "new" {
		t.Fatalf("cache holds %+v, want the new entry", cached)
	}
}
