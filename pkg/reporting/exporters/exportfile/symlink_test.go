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

// A report opened with OpenReplace at a path that is a symlink is written
// through the link. Replace renames a temp file over the path, which would leave
// a plain file at the link's name and the target the user meant empty.
func TestOpenReplaceWritesThroughASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need a privilege on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "report.sarif")
	link := filepath.Join(dir, "link.sarif")
	require.NoError(t, os.WriteFile(target, []byte("old"), 0o600))
	require.NoError(t, os.Symlink(target, link))

	report, err := OpenReplace(link, nil)
	require.NoError(t, err)
	_, err = report.Write([]byte("new report"))
	require.NoError(t, err)
	require.NoError(t, report.Close())

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the path is still a symlink")
	written, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "new report", string(written), "the report reached the link's target")
}

// The same for a link whose target does not exist yet: the report is created at
// the target, and the link stays a link.
func TestOpenReplaceCreatesTheSymlinksTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need a privilege on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "report.sarif")
	link := filepath.Join(dir, "link.sarif")
	require.NoError(t, os.Symlink(target, link))

	report, err := OpenReplace(link, nil)
	require.NoError(t, err)
	_, err = report.Write([]byte("report"))
	require.NoError(t, err)
	require.NoError(t, report.Close())

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the path is still a symlink")
	written, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "report", string(written))
}
