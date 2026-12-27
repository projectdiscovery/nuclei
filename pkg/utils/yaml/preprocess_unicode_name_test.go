package yaml

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPreProcessExpandsAnIncludeWithANonASCIIByteName covers a name whose
// lowercase form has a different byte length: the extension was found on a
// lowercased copy and the offset used to index the original line, so "Ⱥ.yaml"
// panicked with an index out of range and one template ended the whole scan.
func TestPreProcessExpandsAnIncludeWithANonASCIIByteName(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	for _, name := range []string{"Ⱥ.yaml", "caf\xe9.yaml", "İstanbul.yaml"} {
		childPath := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

		data := "# !include:" + childPath + "\nid: root\n"
		require.NotPanics(t, func() {
			out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
			require.NoError(t, err, name)
			require.NotEqual(t, data, string(out), name)
		}, name)
	}
}
