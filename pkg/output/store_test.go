package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The response store keeps a bounded number of files open and one file per
// host and template, and returns what went wrong instead of logging it.
func TestResponseStoreKeepsBoundedHandles(t *testing.T) {
	dir := t.TempDir()
	store := newResponseStore(dir, 2)

	for host := 0; host < 5; host++ {
		require.NoError(t, store.Write(fmt.Sprintf("host-%d", host), "template", "http", "response"))
		require.LessOrEqual(t, len(store.open), 2, "no more files are open than the bound")
	}
	require.NoError(t, store.Close())

	files, err := filepath.Glob(filepath.Join(dir, "http", "*.txt"))
	require.NoError(t, err)
	require.Len(t, files, 5, "each host and template has its own file")
}

func TestResponseStoreReusesOnlyBoundedRecordBuffers(t *testing.T) {
	dir := t.TempDir()
	store := newResponseStore(dir, 1)
	large := strings.Repeat("x", 64*1024)
	for _, response := range []string{"first", large, "last"} {
		require.NoError(t, store.Write("host", "template", "http", response))
		require.LessOrEqual(t, cap(store.record), 64*1024)
	}
	require.NoError(t, store.Close())
	data, err := os.ReadFile(filepath.Join(dir, "http", "host_template.txt"))
	require.NoError(t, err)
	require.Equal(t, "first\n"+large+"\nlast\n", string(data))
}

// One file that cannot be written is that file's failure. The responses of the
// other hosts and templates still reach their own files instead of the store
// giving up on all of them.
func TestResponseStoreKeepsStoringAfterOneFileFails(t *testing.T) {
	dir := t.TempDir()
	// a directory where the first host's response file would go
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "http", "blocked_template.txt"), 0o700))

	store := newResponseStore(dir, 2)
	require.Error(t, store.Write("blocked", "template", "http", "response"), "the unwritable file reports its failure")

	require.NoError(t, store.Write("other", "template", "http", "response"), "the other host still stores its response")
	require.NoError(t, store.Close())

	data, err := os.ReadFile(filepath.Join(dir, "http", "other_template.txt"))
	require.NoError(t, err)
	require.Equal(t, "response\n", string(data))
}

// A write that fails is that file's failure. Evicting the file latches its
// error, and a later response must still be stored rather than being refused
// with the evicted file's error.
func TestResponseStoreKeepsStoringAfterAFailedWrite(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("/dev/full is not available on this platform")
	}

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "http"), 0o700))
	// a write to /dev/full fails with ENOSPC while the open succeeds
	require.NoError(t, os.Symlink("/dev/full", filepath.Join(dir, "http", "full_template.txt")))

	store := newResponseStore(dir, 1)
	require.Error(t, store.Write("full", "template", "http", "response"), "the failed write reports its failure")

	// the failing file is evicted here, which latches its error
	require.NoError(t, store.Write("other", "template", "http", "response"), "the next response is still stored")
	require.NoError(t, store.Write("third", "template", "http", "response"), "a response after the eviction is still stored")
	// the failed write is reported once, from Close, and does not stop the store
	require.Error(t, store.Close(), "the failed write is reported at exit")

	data, err := os.ReadFile(filepath.Join(dir, "http", "third_template.txt"))
	require.NoError(t, err)
	require.Equal(t, "response\n", string(data))
}
