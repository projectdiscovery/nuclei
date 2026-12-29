package runner

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// useTemporaryCache points the recovery copy at a temporary directory, so a test
// neither writes to the developer's own cache nor fails where there is none.
func useTemporaryCache(t *testing.T) string {
	t.Helper()
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)
	root, err := os.UserCacheDir()
	require.NoError(t, err)
	return filepath.Join(root, "nuclei", "resume")
}

// TestSaveResumeConfigReplacesTheCheckpoint guards the write: the checkpoint is
// written beside the target and renamed over it, so an interrupted write cannot
// leave a truncated file where the previous progress was.
func TestSaveResumeConfigReplacesTheCheckpoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a renamed file can keep the identity the previous one had on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte("{\"Current\":{}}"), 0o600))
	before, err := os.Stat(path)
	require.NoError(t, err)

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(path))

	after, err := os.Stat(path)
	require.NoError(t, err)
	require.False(t, os.SameFile(before, after), "the checkpoint was written in place")

	// no temporary file is left behind
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

// TestSaveResumeConfigKeepsThePreviousCheckpointWhenTheWriteFails guards what a
// failed write leaves behind: with -resume the checkpoint is also the progress
// being resumed from, so the previous one has to survive. The failure is injected
// into the write itself, so the real writer runs up to it and what it does with
// the temporary file afterwards is part of what the test checks.
func TestSaveResumeConfigKeepsThePreviousCheckpointWhenTheWriteFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	previous := []byte("{\"Current\":{\"template-id\":{\"DoAbove\":3}}}")
	require.NoError(t, os.WriteFile(path, previous, 0o600))

	original := writeResumeTemp
	writeResumeTemp = func(*os.File, []byte) error { return errors.New("no space left on device") }
	t.Cleanup(func() { writeResumeTemp = original })

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.ErrorContains(t, runner.SaveResumeConfig(path), "no space left on device")

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, previous, got, "the previous checkpoint was lost")

	// the temporary file the failed write created is not left behind
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

// TestLoadResumeCfgNamesTheFileItCouldNotUse guards the message a bad checkpoint
// produces: the path comes from -resume, and a decoder error on its own says
// nothing about which file to look at.
func TestLoadResumeCfgNamesTheFileItCouldNotUse(t *testing.T) {
	dir := t.TempDir()

	truncated := filepath.Join(dir, "truncated.cfg")
	require.NoError(t, os.WriteFile(truncated, []byte(`{"Current":{"id":{"DoAb`), 0o600))
	_, err := loadResumeCfg(truncated)
	require.ErrorContains(t, err, truncated)
	require.ErrorContains(t, err, "not a checkpoint this version wrote")

	missing := filepath.Join(dir, "missing.cfg")
	_, err = loadResumeCfg(missing)
	require.ErrorContains(t, err, missing)
	require.ErrorContains(t, err, "read resume file")
}

// TestLoadResumeCfgLoadsACheckpoint guards the read side: a checkpoint this
// version wrote comes back with its progress.
func TestLoadResumeCfgLoadsACheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{"template-id":{"inFlight":{"4":{}}}}}`), 0o600))

	resumeCfg, err := loadResumeCfg(path)
	require.NoError(t, err)
	info, ok := resumeCfg.ResumeFrom["template-id"]
	require.True(t, ok, "the checkpoint lost its entry")
	require.False(t, info.IsCompleted())
	require.EqualValues(t, 4, info.GetSkipUnder())
	require.EqualValues(t, 4, info.GetDoAbove())
}

// TestLoadResumeCfgRejectsAnEmptyCheckpoint guards a file that decodes without an
// error but holds nothing: "null" and an empty file both decode into an empty
// checkpoint, which would restart the scan from the beginning.
func TestLoadResumeCfgRejectsAnEmptyCheckpoint(t *testing.T) {
	dir := t.TempDir()

	nullPath := filepath.Join(dir, "null.cfg")
	require.NoError(t, os.WriteFile(nullPath, []byte("null\n"), 0o600))
	_, err := loadResumeCfg(nullPath)
	require.ErrorContains(t, err, "holds no progress")

	emptyPath := filepath.Join(dir, "empty.cfg")
	require.NoError(t, os.WriteFile(emptyPath, nil, 0o600))
	_, err = loadResumeCfg(emptyPath)
	require.ErrorContains(t, err, emptyPath)
}

// TestLoadResumeCfgHandlesNullResumeFields guards a checkpoint with an explicit
// null field: decoding leaves a nil map or a nil entry where the compile pass
// and the scan expect one.
func TestLoadResumeCfgHandlesNullResumeFields(t *testing.T) {
	dir := t.TempDir()

	nullMap := filepath.Join(dir, "nullmap.cfg")
	require.NoError(t, os.WriteFile(nullMap, []byte(`{"resumeFrom":null}`), 0o600))
	cfg, err := loadResumeCfg(nullMap)
	require.NoError(t, err)
	require.NotNil(t, cfg.ResumeFrom)
	require.NotNil(t, cfg.Current)
	cfg.ResumeFrom["template-id"] = &types.ResumeInfo{}

	nullEntry := filepath.Join(dir, "nullentry.cfg")
	require.NoError(t, os.WriteFile(nullEntry, []byte(`{"resumeFrom":{"template-id":null}}`), 0o600))
	_, err = loadResumeCfg(nullEntry)
	require.ErrorContains(t, err, nullEntry)
	require.ErrorContains(t, err, "template-id")
}

// TestSaveResumeConfigFollowsASymlinkedCheckpoint guards a checkpoint reached
// through a symlink: the file the link names is the one that is updated, rather
// than the link being replaced by a regular file.
func TestSaveResumeConfigFollowsASymlinkedCheckpoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "actual.cfg")
	// the seed must not satisfy the assertion below, or a save that writes the
	// wrong file would pass
	require.NoError(t, os.WriteFile(target, []byte(`{"stale":true}`), 0o600))
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink(target, link))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(link))

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the checkpoint link was replaced by a regular file")
	written, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Contains(t, string(written), "resumeFrom", "the link's target was not written")
	require.NotContains(t, string(written), "stale", "the seed is still there, so nothing was written")
}

// TestSaveResumeConfigCreatesTheTargetOfADanglingCheckpointLink guards a link
// whose target does not exist yet: the checkpoint is created where the link
// points, and the link stays a link.
func TestSaveResumeConfigCreatesTheTargetOfADanglingCheckpointLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "actual.cfg")
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink(target, link))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(link))

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the checkpoint link was replaced by a regular file")
	_, err = os.Stat(target)
	require.NoError(t, err, "the checkpoint was not created where the link points")
}

// TestSaveResumeConfigResolvesALinkTargetThroughAnotherLink guards a checkpoint
// link whose target walks through a second link: the target is a path, so
// "pivot/../actual.cfg" names the file above the directory "pivot" points at.
// Collapsing the ".." against the link's own name instead picks a file in the
// link's directory, and the rename overwrites it.
func TestSaveResumeConfigResolvesALinkTargetThroughAnotherLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	local := filepath.Join(dir, "local")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "remote", "sub"), 0o700))
	require.NoError(t, os.MkdirAll(local, 0o700))
	require.NoError(t, os.Symlink(filepath.Join("..", "remote", "sub"), filepath.Join(local, "pivot")))

	// the unrelated file the lexical join would have picked
	unrelated := filepath.Join(local, "actual.cfg")
	require.NoError(t, os.WriteFile(unrelated, []byte("do not touch"), 0o600))
	link := filepath.Join(local, "resume.cfg")
	// the target is written out by hand: filepath.Join would collapse the ".."
	require.NoError(t, os.Symlink("pivot/../actual.cfg", link))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(link))

	kept, err := os.ReadFile(unrelated)
	require.NoError(t, err)
	require.Equal(t, "do not touch", string(kept), "the save overwrote a file the link does not name")
	written, err := os.ReadFile(filepath.Join(dir, "remote", "actual.cfg"))
	require.NoError(t, err, "the checkpoint was not written where the link chain points")
	require.Contains(t, string(written), "resumeFrom")
}

// TestSaveResumeConfigWritesACheckpointWithALongName guards the temporary file's
// name: it is built from a short fixed pattern, so a checkpoint whose own name is
// near the filesystem's limit still gets its progress saved.
func TestSaveResumeConfigWritesACheckpointWithALongName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a renamed file can keep the identity the previous one had on Windows")
	}
	path := filepath.Join(t.TempDir(), strings.Repeat("c", 246)+".cfg")
	// an existing checkpoint is the case that matters: the write has to replace it
	// without truncating it, so it cannot fall back to writing in place
	require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{}}`), 0o600))
	before, err := os.Stat(path)
	require.NoError(t, err)

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(path))

	after, err := os.Stat(path)
	require.NoError(t, err)
	// the in-place fallback would also succeed here, so the identity is what tells
	// a replacement from a write that leaves the file in the state it was in
	require.False(t, os.SameFile(before, after), "the checkpoint was written in place")
	written, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(written), "resumeFrom")
}

// TestSaveResumeConfigResolvesARelativeCheckpointPath guards a checkpoint named
// by a relative path whose link points above its own directory: the ".." has to
// step up from the link's directory, which needs an absolute base, or the
// checkpoint lands beside the link and an unrelated file is overwritten.
func TestSaveResumeConfigResolvesARelativeCheckpointPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	previous, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(previous) })

	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sub", "actual.cfg"), []byte("do not touch"), 0o600))
	require.NoError(t, os.Symlink("../actual.cfg", filepath.Join(dir, "sub", "resume.cfg")))
	// the link is named relative to its own directory, so the base it resolves
	// against is "." unless the base is made absolute first
	require.NoError(t, os.Chdir(filepath.Join(dir, "sub")))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig("resume.cfg"))

	kept, err := os.ReadFile(filepath.Join(dir, "sub", "actual.cfg"))
	require.NoError(t, err)
	require.Equal(t, "do not touch", string(kept), "the save overwrote a file the link does not name")
	written, err := os.ReadFile(filepath.Join(dir, "actual.cfg"))
	require.NoError(t, err, "the checkpoint was not written where the link points")
	require.Contains(t, string(written), "resumeFrom")
}

// TestSaveResumeConfigKeepsANestedDanglingLink guards a link whose target is
// another link that points at a file that does not exist yet: the inner link has
// to stay a link and its target has to be created, rather than the checkpoint
// replacing the inner link with a regular file.
func TestSaveResumeConfigKeepsANestedDanglingLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	inner := filepath.Join(dir, "inner")
	require.NoError(t, os.Symlink("missing.cfg", inner))
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink("inner", link))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(link))

	info, err := os.Lstat(inner)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the inner link was replaced by a regular file")
	written, err := os.ReadFile(filepath.Join(dir, "missing.cfg"))
	require.NoError(t, err, "the checkpoint was not created where the link chain points")
	require.Contains(t, string(written), "resumeFrom")
}

// TestSaveResumeConfigReportsALinkLoop guards a chain of links that never reaches
// a file: the write follows the link the way the kernel does, reports the loop,
// and leaves the progress it could not place in a named copy rather than losing
// it. The link in the loop stays a link.
func TestSaveResumeConfigReportsALinkLoop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	useTemporaryCache(t)
	dir := t.TempDir()
	inner := filepath.Join(dir, "inner")
	require.NoError(t, os.Symlink("inner", inner))
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink("inner", link))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	err := runner.SaveResumeConfig(link)
	require.ErrorContains(t, err, "too many levels of symbolic links")
	require.ErrorContains(t, err, "the progress was saved to", "the checkpoint the write could not place is kept and named")

	info, statErr := os.Lstat(inner)
	require.NoError(t, statErr)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "a link in the loop was replaced by a regular file")
}

// TestSaveResumeConfigKeepsTheCheckpointWhenTheRenameFails guards the last step of
// the write: a checkpoint that cannot be replaced, as a bind-mounted file cannot
// be, is written in place instead of being lost. The rename is failed while the
// rest of the writer runs, so the test proves the fallback and not just that an
// error is returned.
func TestSaveResumeConfigKeepsTheCheckpointWhenTheRenameFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.cfg")
	// the seed must not satisfy the assertion below, or a fallback that writes
	// nothing would pass
	require.NoError(t, os.WriteFile(path, []byte(`{"stale":true}`), 0o600))
	useTemporaryCache(t)

	original := renameResumeFile
	renameResumeFile = func(string, string) error { return errors.New("device or resource busy") }
	t.Cleanup(func() { renameResumeFile = original })

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(path))

	written, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(written), "resumeFrom", "the checkpoint was not written in place")
	require.NotContains(t, string(written), "stale", "the seed is still there, so nothing was written")
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, entries, 1, "a temporary file was left behind: %v", entries)
}

// TestSaveResumeConfigKeepsTheCheckpointMode guards the mode of a checkpoint that
// is replaced: a run under sudo must not leave a file its owner can no longer
// read, so the new file keeps the permissions the old one had.
func TestSaveResumeConfigKeepsTheCheckpointMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod only clears the read-only attribute on Windows, so the mode it reports is not the one set here")
	}
	path := filepath.Join(t.TempDir(), "checkpoint.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{}}`), 0o600))
	require.NoError(t, os.Chmod(path, 0o644))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(path))

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "the save changed the checkpoint's mode")
}

// TestSaveResumeConfigWritesInPlaceWhenTheDirectoryRejectsATempFile guards the
// directory that can hold a file it already contains but not a new one, which is
// how a read-only bind mount of a directory behaves.
func TestSaveResumeConfigWritesInPlaceWhenTheDirectoryRejectsATempFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a directory whose mode forbids it")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoint.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"stale":true}`), 0o600))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	useTemporaryCache(t)

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(path))

	written, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(written), "resumeFrom", "the checkpoint was not written in place")
	require.NotContains(t, string(written), "stale", "the seed is still there, so nothing was written")
}

// TestSaveResumeFileInPlaceSavesTheCopyBeforeTheWrite guards the order of the
// fallback: the in-place write truncates the only checkpoint, so the copy has to
// be on the disk before the write starts, not after it fails. A process killed
// inside the write never returns an error and never reaches a copy made later.
func TestSaveResumeFileInPlaceSavesTheCopyBeforeTheWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the cache directory comes from LocalAppData on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoint.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{}}`), 0o600))

	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	// os.UserCacheDir reads LocalAppData on Windows and HOME/Library/Caches on
	// macOS, and XDG_CACHE_HOME only elsewhere
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)
	cacheRoot, err := os.UserCacheDir()
	require.NoError(t, err)
	resumeDir := filepath.Join(cacheRoot, "nuclei", "resume")

	copyPresent := false
	original := writeFileInPlace
	writeFileInPlace = func(string, []byte, fs.FileMode) error {
		copies, err := filepath.Glob(filepath.Join(resumeDir, "*.cfg"))
		require.NoError(t, err)
		copyPresent = len(copies) == 1
		return errors.New("interrupted")
	}
	t.Cleanup(func() { writeFileInPlace = original })

	err = writeResumeFileInPlace(path, []byte(`{"resumeFrom":{"position":3}}`))
	require.Error(t, err)
	require.True(t, copyPresent, "the copy was not on the disk when the in-place write started")
	require.Contains(t, err.Error(), resumeDir, "the error does not name the copy")
}

// TestSaveResumeConfigDoesNotFollowAReplacedTempFile guards a directory another
// user owns: the temporary file is created beside the checkpoint, and that user
// can swap the name for a link to a file of their choosing. The mode and the
// owner are set through the descriptor, so the link is not followed, and the
// rename does not put the link under the checkpoint's name.
func TestSaveResumeConfigDoesNotFollowAReplacedTempFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the mode this test watches is not a mode on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoint.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{}}`), 0o644))

	victim := filepath.Join(t.TempDir(), "victim.cfg")
	require.NoError(t, os.WriteFile(victim, []byte("do not touch"), 0o600))

	original := resumeTempFileHook
	resumeTempFileHook = func(name string) {
		// what another user who owns the directory can do between the create and
		// the write
		require.NoError(t, os.Remove(name))
		require.NoError(t, os.Symlink(victim, name))
	}
	t.Cleanup(func() { resumeTempFileHook = original })

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	err := runner.SaveResumeConfig(path)
	require.Error(t, err, "the save used a temporary file another user replaced")

	info, statErr := os.Stat(victim)
	require.NoError(t, statErr)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the link was followed and the victim's mode changed")
	kept, readErr := os.ReadFile(victim)
	require.NoError(t, readErr)
	require.Equal(t, "do not touch", string(kept))
}

// The copy is what makes an in-place write survivable, so a write that cannot
// save one does not start: truncating the checkpoint without it would leave
// neither the old progress nor the new one.
func TestSaveResumeConfigKeepsTheCheckpointWhenNoCopyCanBeSaved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoint.cfg")
	previous := []byte(`{"resumeFrom":{"position":1}}`)
	require.NoError(t, os.WriteFile(path, previous, 0o600))

	// a cache directory that cannot be created
	cache := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(cache, []byte("x"), 0o600))
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)
	// nor can the system temporary directory, where the copy goes without a cache
	t.Setenv("TMPDIR", cache)
	t.Setenv("TMP", cache)
	t.Setenv("TEMP", cache)

	// force the in-place fallback
	original := renameResumeFile
	renameResumeFile = func(string, string) error { return errors.New("device or resource busy") }
	t.Cleanup(func() { renameResumeFile = original })

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	err := runner.SaveResumeConfig(path)
	require.Error(t, err, "the save truncated the checkpoint with no copy to fall back on")

	got, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, previous, got, "the checkpoint was truncated without a copy")
}

// A checkpoint whose own name is near the filesystem's limit still gets a
// recovery copy: the copy's name comes from a fixed short pattern, not from the
// checkpoint's name, which has no room for a suffix.
func TestSaveResumeConfigCopiesALongNamedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, strings.Repeat("c", 246)+".cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{"position":1}}`), 0o600))

	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)

	// the rename fails and the in-place write is interrupted, so the copy is what
	// is left and the error has to name it
	originalRename := renameResumeFile
	renameResumeFile = func(string, string) error { return errors.New("device or resource busy") }
	t.Cleanup(func() { renameResumeFile = originalRename })
	originalWrite := writeFileInPlace
	writeFileInPlace = func(string, []byte, fs.FileMode) error { return errors.New("interrupted") }
	t.Cleanup(func() { writeFileInPlace = originalWrite })

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	err := runner.SaveResumeConfig(path)
	require.Error(t, err)

	// the copy path is what the error names after its marker, not the last word:
	// a temporary directory can contain spaces
	const marker = "(the progress was saved to "
	message := err.Error()
	at := strings.LastIndex(message, marker)
	require.Greater(t, at, -1, "the error does not name a copy: %v", err)
	copyPath := strings.TrimSuffix(message[at+len(marker):], ")")
	saved, readErr := os.ReadFile(copyPath)
	require.NoError(t, readErr, "the error does not name a copy that exists: %v", err)
	require.Contains(t, string(saved), "resumeFrom")
}

// A link target that steps through a component which is not a directory is
// invalid: the kernel never enters it, so the ".." after it must not step out and
// name an unrelated file.
func TestSaveResumeConfigRejectsATargetThroughANonDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.cfg")
	require.NoError(t, os.WriteFile(victim, []byte("do not touch"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "blocker"), []byte("x"), 0o600))
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink("blocker/../victim.cfg", link))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.Error(t, runner.SaveResumeConfig(link), "an invalid link target was accepted")

	kept, readErr := os.ReadFile(victim)
	require.NoError(t, readErr)
	require.Equal(t, "do not touch", string(kept), "the save replaced a file the link target does not name")
}

// A save that can neither replace the checkpoint nor save a recovery copy keeps
// the synced temporary file: it holds the newest progress, and removing it would
// leave nothing but the previous checkpoint.
func TestSaveResumeConfigKeepsTheSyncedTempWhenNoCopyCanBeSaved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoint.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"stale":true}`), 0o600))

	// a cache location that cannot be a directory
	cache := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(cache, []byte("x"), 0o600))
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)
	// nor can the system temporary directory, where the copy goes without a cache
	t.Setenv("TMPDIR", cache)
	t.Setenv("TMP", cache)
	t.Setenv("TEMP", cache)

	original := renameResumeFile
	renameResumeFile = func(string, string) error { return errors.New("device or resource busy") }
	t.Cleanup(func() { renameResumeFile = original })

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	err := runner.SaveResumeConfig(path)
	require.Error(t, err)

	const marker = "(the progress is in "
	message := err.Error()
	at := strings.LastIndex(message, marker)
	require.Greater(t, at, -1, "the error does not name the temporary file: %v", err)
	tempPath := strings.TrimSuffix(message[at+len(marker):], ")")
	saved, readErr := os.ReadFile(tempPath)
	require.NoError(t, readErr, "the temporary file the error names is gone: %v", err)
	require.Contains(t, string(saved), "resumeFrom", "the kept temporary file is not the new progress")
}

// TestLoadResumeCfgReportsAnEmptyCheckpointAsEmpty guards the message a zero-byte
// checkpoint produces. A version interrupted right after truncating it leaves one
// behind, and the decode fails on it first, so the file was reported as one this
// version did not write rather than as the empty one it is.
func TestLoadResumeCfgReportsAnEmptyCheckpointAsEmpty(t *testing.T) {
	dir := t.TempDir()

	for name, content := range map[string]string{"empty.cfg": "", "null.cfg": "null\n"} {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

		_, err := loadResumeCfg(path)
		require.ErrorContains(t, err, "is empty, so it holds no progress to resume from", name)
		require.NotContains(t, err.Error(), "not a checkpoint this version wrote", name)
	}
}

// TestSaveResumeFileInPlaceDoesNotReportAFailedSyncAsAFailedSave guards the answer
// a caller gets when the checkpoint is on the disk but the directory holding its
// name could not be opened or synced. The save worked, so it is not reported as a
// failure: a CLI or SDK user told that the progress could not be saved stops a run
// that could have resumed from it.
func TestSaveResumeFileInPlaceDoesNotReportAFailedSyncAsAFailedSave(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod only clears the read-only attribute on Windows, so the mode it reports is not the one set here")
	}
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory whose mode forbids it")
	}
	useTemporaryCache(t)

	// a directory that can be written to and entered but not read: a file inside
	// it can be created and replaced, and os.Open on the directory itself fails,
	// which is what syncDirectory does
	unreadable := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		require.NoError(t, os.Chmod(dir, 0o300))
		return dir
	}

	t.Run("an existing checkpoint needs no directory sync", func(t *testing.T) {
		dir := t.TempDir()
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		path := filepath.Join(dir, "checkpoint.cfg")
		require.NoError(t, os.WriteFile(path, []byte(`{"resumeFrom":{}}`), 0o600))
		require.NoError(t, os.Chmod(dir, 0o300))

		require.NoError(t, writeResumeFileInPlace(path, []byte(`{"resumeFrom":{"position":3}}`)))
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		require.JSONEq(t, `{"resumeFrom":{"position":3}}`, string(content))
	})

	t.Run("a new checkpoint is still saved when its entry cannot be synced", func(t *testing.T) {
		dir := unreadable(t)
		path := filepath.Join(dir, "checkpoint.cfg")

		require.NoError(t, writeResumeFileInPlace(path, []byte(`{"resumeFrom":{"position":3}}`)))
		require.NoError(t, os.Chmod(dir, 0o700))
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		require.JSONEq(t, `{"resumeFrom":{"position":3}}`, string(content))
	})
}

// A symlinked checkpoint is written in place after a recovery copy is saved, and
// a run with no usable cache, such as a container user whose HOME is read-only,
// still saves it: the copy goes to the system temporary directory, where the base
// wrote the checkpoint through the link with no copy at all.
func TestSaveResumeConfigSavesASymlinkedCheckpointWithoutACache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "actual.cfg")
	require.NoError(t, os.WriteFile(target, []byte(`{"stale":true}`), 0o600))
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink(target, link))

	cache := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(cache, []byte("x"), 0o600))
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(link))

	written, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Contains(t, string(written), "resumeFrom", "the link's target was not written")
	entries, err := os.ReadDir(temp)
	require.NoError(t, err)
	require.Empty(t, entries, "the recovery copy was not removed after the save")
}

// A cache directory that already exists but refuses new files, as one baked into
// a read-only image does, is as unusable as one that cannot be created: MkdirAll
// succeeds on it, so the copy has to fall back when the file cannot be created
// there.
func TestSaveResumeConfigSavesASymlinkedCheckpointWithAReadOnlyCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "actual.cfg")
	require.NoError(t, os.WriteFile(target, []byte(`{"stale":true}`), 0o600))
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink(target, link))

	cacheDir := useTemporaryCache(t)
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))
	require.NoError(t, os.Chmod(cacheDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(cacheDir, 0o700) })
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(link))

	written, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Contains(t, string(written), "resumeFrom", "the link's target was not written")
	entries, err := os.ReadDir(temp)
	require.NoError(t, err)
	require.Empty(t, entries, "the recovery copy was not removed after the save")
}
