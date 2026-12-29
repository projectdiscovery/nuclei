package generators

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPayloadCacheRejectsARewriteThatKeepsSizeAndModTime pins that a payload
// file rewritten in place at the same size with its modification time restored
// - what rsync -t, tar with stored mtimes or cp -p leave behind - does not keep
// serving the lines of the file it replaced. Size and modification time cannot
// tell the two files apart; the inode change time can, where the platform has
// one.
func TestPayloadCacheRejectsARewriteThatKeepsSizeAndModTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "words.txt")

	oldBody := "alpha\nbravo\n"
	newBody := "charl\ndelta\n"
	if len(oldBody) != len(newBody) {
		t.Fatalf("the two bodies must be the same size, got %d and %d", len(oldBody), len(newBody))
	}
	if err := os.WriteFile(path, []byte(oldBody), 0o644); err != nil {
		t.Fatalf("could not write the payload: %v", err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatalf("could not stat the payload: %v", err)
	}
	if _, ok := changeTimeOf(original); !ok {
		t.Skip("this platform exposes no change time, so size and modification time are all there is")
	}
	modTime := original.ModTime()

	cache := newPayloadFileCache(1 << 20)
	cache.put(path, original, []string{"alpha", "bravo"})
	if _, ok := cache.get(path, original); !ok {
		t.Fatalf("the first read must be served from the cache")
	}

	if err := os.WriteFile(path, []byte(newBody), 0o644); err != nil {
		t.Fatalf("could not rewrite the payload: %v", err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("could not restore the modification time: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("could not stat the payload after the rewrite: %v", err)
	}
	if after.Size() != original.Size() || !after.ModTime().Equal(original.ModTime()) {
		t.Fatalf("the rewrite must keep the size and the modification time, got size %d and mtime %s", after.Size(), after.ModTime())
	}

	if lines, ok := cache.get(path, after); ok {
		t.Fatalf("the cache served %v for a file that now holds %q", lines, newBody)
	}
}

// TestPayloadCacheStillServesAnUnchangedFile pins the other side of the same
// check: a file that was not touched keeps being served from the cache.
func TestPayloadCacheStillServesAnUnchangedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(path, []byte("alpha\nbravo\n"), 0o644); err != nil {
		t.Fatalf("could not write the payload: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("could not stat the payload: %v", err)
	}

	cache := newPayloadFileCache(1 << 20)
	cache.put(path, info, []string{"alpha", "bravo"})

	again, err := os.Stat(path)
	if err != nil {
		t.Fatalf("could not stat the payload again: %v", err)
	}
	lines, ok := cache.get(path, again)
	if !ok {
		t.Fatalf("an unchanged file must still be served from the cache")
	}
	if len(lines) != 2 || lines[0] != "alpha" {
		t.Fatalf("the cached lines changed, got %v", lines)
	}
}

// TestPayloadCacheDoesNotJoinAReadOfAReplacedFile pins that a caller that stats
// a file replaced at the same size with its modification time restored starts
// its own read instead of waiting on a read of the file it replaced.
func TestPayloadCacheDoesNotJoinAReadOfAReplacedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "words.txt")

	oldBody := "alpha\nbravo\n"
	newBody := "charl\ndelta\n"
	if err := os.WriteFile(path, []byte(oldBody), 0o644); err != nil {
		t.Fatalf("could not write the payload: %v", err)
	}
	first, err := os.Stat(path)
	if err != nil {
		t.Fatalf("could not stat the payload: %v", err)
	}
	if _, ok := changeTimeOf(first); !ok {
		t.Skip("this platform exposes no change time, so size and modification time are all there is")
	}
	modTime := first.ModTime()

	cache := newPayloadFileCache(1 << 20)
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = cache.readOnce(path, first, func() ([]string, error) {
			close(started)
			<-release
			return []string{"alpha", "bravo"}, nil
		})
	}()
	<-started

	if err := os.WriteFile(path, []byte(newBody), 0o644); err != nil {
		t.Fatalf("could not rewrite the payload: %v", err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("could not restore the modification time: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("could not stat the payload after the rewrite: %v", err)
	}

	read := false
	lines, err := cache.readOnce(path, after, func() ([]string, error) {
		read = true
		return []string{"charl", "delta"}, nil
	})
	close(release)
	<-done

	if err != nil {
		t.Fatalf("the second read failed: %v", err)
	}
	if !read {
		t.Fatalf("the second caller joined the read of the replaced file and got %v", lines)
	}
}
