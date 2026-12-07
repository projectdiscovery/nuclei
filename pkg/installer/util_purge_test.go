package installer

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPurgeEmptyDirectoriesUnreadable walks a tree containing an unreadable
// subdirectory. WalkDir reports it twice, so before the fix it was listed
// twice, treated as empty and removed, and the second isEmptyDir walked the
// removed path and dereferenced a nil fs.DirEntry.
func TestPurgeEmptyDirectoriesUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ignores POSIX permission bits on mkdir")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read chmod-000 directories")
	}
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "locked"), 0o000))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) })

	require.NotPanics(t, func() { PurgeEmptyDirectories(root) })
	// the unreadable directory must still exist: not known to be empty
	_, err := os.Stat(filepath.Join(root, "locked"))
	require.NoError(t, err)
}

// TestIsEmptyDirUnreadable: an unreadable directory is not known to be empty.
func TestIsEmptyDirUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ignores POSIX permission bits on mkdir")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read chmod-000 directories")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	require.NoError(t, os.Mkdir(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	require.False(t, isEmptyDir(locked))
}

// TestPurgeEmptyDirectoriesNormal keeps the original behavior pinned: empty
// directory trees are removed, trees with files are kept.
func TestPurgeEmptyDirectoriesNormal(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "a", "b"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "c"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "c", "t.yaml"), []byte("id: x"), 0o644))

	PurgeEmptyDirectories(root)

	_, err := os.Stat(filepath.Join(root, "a"))
	require.True(t, os.IsNotExist(err))
	_, err = os.Stat(filepath.Join(root, "c", "t.yaml"))
	require.NoError(t, err)
	// root itself is kept: it is not empty while c survives
	_, err = os.Stat(root)
	require.NoError(t, err)
}

// A path that does not exist makes WalkDir call the callback with a nil
// fs.DirEntry and an error. This reaches that path without chmod, so it runs on
// Windows and as root too.
func TestPurgeEmptyDirectoriesMissingDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	require.NotPanics(t, func() { PurgeEmptyDirectories(missing) })
	require.False(t, isEmptyDir(missing), "a directory that cannot be read is not known to be empty")
}
