package runner

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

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
// being resumed from, so the previous one has to survive.
func TestSaveResumeConfigKeepsThePreviousCheckpointWhenTheWriteFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	previous := []byte("{\"Current\":{\"template-id\":{\"DoAbove\":3}}}")
	require.NoError(t, os.WriteFile(path, previous, 0o600))

	original := writeResumeFile
	writeResumeFile = func(string, []byte) error { return errors.New("no space left on device") }
	t.Cleanup(func() { writeResumeFile = original })

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.ErrorContains(t, runner.SaveResumeConfig(path), "no space left on device")

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, previous, got, "the previous checkpoint was lost")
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

// TestSaveResumeConfigFollowsASymlinkedCheckpoint guards a checkpoint reached
// through a symlink: the file the link names is the one that is updated, rather
// than the link being replaced by a regular file.
func TestSaveResumeConfigFollowsASymlinkedCheckpoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege the test user may not have")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "actual.cfg")
	require.NoError(t, os.WriteFile(target, []byte(`{"resumeFrom":{}}`), 0o600))
	link := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.Symlink(target, link))

	runner := &Runner{resumeCfg: types.NewResumeCfg()}
	require.NoError(t, runner.SaveResumeConfig(link))

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the checkpoint link was replaced by a regular file")
	written, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Contains(t, string(written), "resumeFrom")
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
