package yaml

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPreProcessLeavesADirectiveInsideAQuotedValue guards a template that only
// mentions the directive: the text is part of a quoted string, so expanding it
// would rewrite the value and refusing it would stop the template from loading.
func TestPreProcessLeavesADirectiveInsideAQuotedValue(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	for _, data := range []string{
		// a quoted value on one line
		`info:
  description: "usage: # !include:` + childPath + ` in a template"
`,
		// a quoted value that runs over several lines
		`info:
  description: "line one
  # !include:` + childPath + `
  line three"
`,
		// a single-quoted value with an escaped quote in it
		`info:
  description: 'it''s # !include:` + childPath + ` here'
`,
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.Equal(t, data, string(out), "the quoted value was rewritten")
	}

	// an apostrophe in a comment does not make the directive after it text
	data := "# don't expand this\nid: root\n# !include:" + childPath + "\n"
	out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotEqual(t, data, string(out), "the directive after the comment was not expanded")
}
