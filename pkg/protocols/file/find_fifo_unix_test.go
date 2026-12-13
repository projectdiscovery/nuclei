//go:build unix

package file

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	permissionutil "github.com/projectdiscovery/utils/permission"
)

// A named pipe in a scanned folder has no writer, so opening it would block
// the scan. The walk must skip it and still return the regular files.
func TestDirectoryWalkSkipsNamedPipe(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "data.txt"), []byte("TEST"), permissionutil.TempFilePermission))
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "pipe.txt"), 0o600))
	request := targetRequest(t, false, []string{"all"}, nil)

	got := collectTargets(t, request, dir, dir)
	require.Equal(t, []string{"data.txt"}, got)
}
