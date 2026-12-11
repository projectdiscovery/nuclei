package output

import (
	"fmt"
	"path/filepath"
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
