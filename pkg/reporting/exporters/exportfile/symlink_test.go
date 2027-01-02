package exportfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// A default report name can be a symlink to a target that does not exist yet.
// The writability check creates that target through the link, so it must not
// then remove the link it did not create: the exporter would write a regular
// file at the default name and leave the intended target empty.
func TestCheckWritableKeepsDanglingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need a privilege on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "link.json")
	require.NoError(t, os.Symlink(target, link))

	require.NoError(t, CheckWritable(link))

	info, err := os.Lstat(link)
	require.NoError(t, err, "the symlink is still there")
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the path is still a symlink")
	dest, err := os.Readlink(link)
	require.NoError(t, err)
	require.Equal(t, target, dest)
}
