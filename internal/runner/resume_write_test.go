package runner

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// TestSaveResumeConfigReplacesTheCheckpoint guards the write: the checkpoint is
// written beside the target and renamed over it, so an interrupted write cannot
// leave a truncated file where the previous progress was.
func TestSaveResumeConfigReplacesTheCheckpoint(t *testing.T) {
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
