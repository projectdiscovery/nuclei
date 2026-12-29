package nuclei

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestSaveResumeCfgReplacesTheCheckpointThroughARename covers the SDK's write,
// which used os.WriteFile and truncated the checkpoint in place: a write that
// stopped halfway left the only copy of the progress destroyed. It goes through
// the runner's writer now, so the checkpoint is replaced by a rename and no
// temporary file is left behind.
func TestSaveResumeCfgReplacesTheCheckpointThroughARename(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a renamed file can keep the identity the previous one had on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"Current":{}}`), 0o600))
	before, err := os.Stat(path)
	require.NoError(t, err)

	engine := &NucleiEngine{
		opts:         &types.Options{Resume: path},
		executerOpts: &protocols.ExecutorOptions{ResumeCfg: types.NewResumeCfg()},
	}
	require.NoError(t, engine.saveResumeCfg())

	after, err := os.Stat(path)
	require.NoError(t, err)
	require.False(t, os.SameFile(before, after), "the checkpoint was truncated in place instead of replaced by a rename")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "a temporary file was left behind")
}

// TestSaveResumeCfgKeepsTheCheckpointWhenTheWriteFails covers the other half: a
// write that cannot complete leaves the previous checkpoint where it was. A
// read-only directory refuses the temporary file the writer needs, so the write
// cannot reach the checkpoint.
func TestSaveResumeCfgKeepsTheCheckpointWhenTheWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a directory whose mode forbids it")
	}
	// the writer keeps a recovery copy under the cache directory, which has to be
	// temporary too, or the test leaves one in the developer's own cache
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	previous := []byte(`{"Current":{"template-id":{"DoAbove":3}}}`)
	require.NoError(t, os.WriteFile(path, previous, 0o600))
	// the directory refuses the temporary file the writer needs, and the
	// checkpoint itself refuses the in-place fallback, so the write cannot land
	require.NoError(t, os.Chmod(dir, 0o500))
	require.NoError(t, os.Chmod(path, 0o400))
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
		_ = os.Chmod(path, 0o600)
	})

	engine := &NucleiEngine{
		opts:         &types.Options{Resume: path},
		executerOpts: &protocols.ExecutorOptions{ResumeCfg: types.NewResumeCfg()},
	}
	require.Error(t, engine.saveResumeCfg())

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, previous, got, "the previous checkpoint was lost")
}
