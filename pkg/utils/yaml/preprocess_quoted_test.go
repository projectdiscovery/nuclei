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

// TestPreProcessExpandsDirectiveAfterAnUnbalancedQuoteInValueText guards quote
// tracking against text that is not a quoted value: a single quote at the start
// of a block scalar line or inside a comment used to open a quoted value that
// never closed, so every later include directive was treated as quoted text and
// left in the output.
func TestPreProcessExpandsDirectiveAfterAnUnbalancedQuoteInValueText(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	for _, data := range []string{
		"http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        ' OR 1=1\n# !include:" + childPath + "\n",
		"info:\n  description: |\n    ' OR 1=1\n# !include:" + childPath + "\n",
		"# note: 'tis\nid: root\n# !include:" + childPath + "\n",
		"info:\n  description: SQL injection - ' OR 1=1 --\n# !include:" + childPath + "\n",
		"info:\n  name: SQL Injection - 'OR 1=1\n  severity: info\n# !include:" + childPath + "\n",
		"info:\n  description: Blind SQLi, ' OR SLEEP(5)-- payload\n# !include:" + childPath + "\n",
		"info:\n  description: Blind SQLi\n    ' OR SLEEP(5)-- payload\n# !include:" + childPath + "\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.NotContains(t, string(out), "!include:", data)
		require.Contains(t, string(out), "- value", data)
	}
}
