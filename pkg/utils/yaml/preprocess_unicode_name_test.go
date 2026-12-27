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
		if err := os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600); err != nil {
			// A name that is not valid UTF-8 cannot be created on every
			// filesystem: APFS and NTFS refuse it outright. The panic this
			// covers is in the preprocessing, not in the file, and the other
			// names in the table are valid UTF-8, so this one is skipped where
			// the filesystem will not hold it.
			t.Logf("skipping %q: the filesystem refuses the name: %v", name, err)
			continue
		}

		data := "# !include:" + childPath + "\nid: root\n"
		require.NotPanics(t, func() {
			out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
			require.NoError(t, err, name)
			require.NotEqual(t, data, string(out), name)
		}, name)
	}
}
