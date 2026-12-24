package replay

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// The corpus is written through the sink, so a scan that is killed while
// recording leaves the previous corpus in place, and the corpus is private.
func TestRecorderWritesTheCorpusOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corpus.jsonl")

	recorder, err := NewRecorder(path, nil)
	require.NoError(t, err)
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), "the corpus is not visible until it is committed")
	require.NoError(t, recorder.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}
