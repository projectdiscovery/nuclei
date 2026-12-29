package yaml

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	yamlChildPath := filepath.ToSlash(childPath)

	for _, data := range []string{
		// a quoted value on one line
		`info:
  description: "usage: # !include:` + yamlChildPath + ` in a template"
`,
		// a quoted value that runs over several lines
		`info:
  description: "line one
  # !include:` + yamlChildPath + `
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

// TestPreProcessLeavesADirectiveInsideAQuotedValueOfAnAnchoredFlowCollection
// guards a flow collection that carries an anchor or a tag: the bracket still
// starts the collection, so the quoted item in it is a value and a directive
// written inside it is string content.
func TestPreProcessLeavesADirectiveInsideAQuotedValueOfAnAnchoredFlowCollection(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))
	yamlChildPath := filepath.ToSlash(childPath)

	for _, data := range []string{
		"a: &x [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"a: !!seq [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"a: &x !!seq [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"a: &x { k: \"line\n# !include:" + yamlChildPath + "\n\" }\n",
		"- &x [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.Equal(t, data, string(out), "the quoted value was rewritten")
	}
}

// TestPreProcessLeavesADirectiveInsideAQuotedValueOfADocumentRoot guards a root
// value after a document start marker: the marker is not a list dash, but the
// quote in the root value is still a quoted scalar and a directive written
// inside it is string content.
func TestPreProcessLeavesADirectiveInsideAQuotedValueOfADocumentRoot(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))
	yamlChildPath := filepath.ToSlash(childPath)

	for _, data := range []string{
		"--- [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"--- &x [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"--- !!seq [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"---\n[ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"--- [\n  \"line\n# !include:" + yamlChildPath + "\n\"\n]\n",
		"--- \"line\n# !include:" + yamlChildPath + "\n\"\n",
		"---\n\"line\n# !include:" + yamlChildPath + "\n\"\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.Equal(t, data, string(out), "the quoted value was rewritten")
	}
}

// TestPreProcessLeavesADirectiveInsideAQuotedValueAfterCommentLines guards a
// key whose value starts on a line after blank and comment lines: the last
// content line still opens the value, so a quoted scalar or flow collection
// there starts a value and a directive written inside it is string content.
func TestPreProcessLeavesADirectiveInsideAQuotedValueAfterCommentLines(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))
	yamlChildPath := filepath.ToSlash(childPath)

	for _, data := range []string{
		"a:\n# comment\n\n  [ \"line\n  # !include:" + yamlChildPath + "\n  \" ]\n",
		"a: # comment\n\n# comment\n  \"line\n  # !include:" + yamlChildPath + "\n  \"\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.Equal(t, data, string(out), "the quoted value was rewritten")
	}

	// a plain scalar content line before the comment lines does not open a
	// value, so the quote after them stays text and the directive expands
	data := "a: plain\n# comment\n\n' OR 1=1\n# !include:" + childPath + "\n'\n"
	out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "!include:")
	require.Contains(t, string(out), "- value")
}

// TestPreProcessLeavesADirectiveInsideAQuotedValueAfterAQuotedKeyWithHash
// guards a quoted key whose text carries a '#' after a space: the '#' is part of
// the key, not a comment, so the key still opens the quoted value on the next
// line and a directive written inside that value stays string content.
func TestPreProcessLeavesADirectiveInsideAQuotedValueAfterAQuotedKeyWithHash(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))
	yamlChildPath := filepath.ToSlash(childPath)

	for _, data := range []string{
		"\"foo # bar\":\n \"line\n # !include:" + yamlChildPath + "\n \"\n",
		"'foo # bar':\n \"line\n # !include:" + yamlChildPath + "\n \"\n",
		"\"foo # bar\": # note\n \"line\n # !include:" + yamlChildPath + "\n \"\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.Equal(t, data, string(out), "the quoted value was rewritten")
	}
}

// TestPreProcessLeavesDirectiveInsideValidYAMLValues guards the YAML parser
// decision on valid inputs: a root flow collection after a comment line, a
// quoted key with a hash, an anchor or tag with the bracket on the next line,
// and a value after a comment line.
func TestPreProcessLeavesDirectiveInsideValidYAMLValues(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))
	yamlChildPath := filepath.ToSlash(childPath)

	for _, data := range []string{
		"# comment\n[ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"\"foo # bar\":\n  \"line\n  # !include:" + yamlChildPath + "\n  \"\n",
		"a: &x\n  [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"a: !!seq\n  [ \"line\n# !include:" + yamlChildPath + "\n\" ]\n",
		"a:\n  # comment\n  \"line\n  # !include:" + yamlChildPath + "\n  \"\n",
		"a: # comment\n  \"line\n  # !include:" + yamlChildPath + "\n  \"\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.Equal(t, data, string(out), "the quoted value was rewritten")
	}
}

// TestPreProcessLeavesDirectiveWithOddNameInQuotedValueAndManyInBlockScalar
// guards directives whose names stay in the parsed copy: a quoted value that
// holds a directive line whose name carries a quote or other odd characters is
// still valid YAML and stays untouched, and a block scalar with a few thousand
// directives is classified in one pass over its value.
func TestPreProcessLeavesDirectiveWithOddNameInQuotedValueAndManyInBlockScalar(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	for _, data := range []string{
		"info:\n  description: \"line\n  # !include:child'[odd].yaml\n  end\"\n",
		"info:\n  description: 'line\n  # !include:child''\"[odd]\".yaml\n  end'\n",
		"info:\n  description: \"line\n  # !include:child\\\"[odd]#2.yaml\n  end\"\n",
		"a: 'x\n# !include:''child.yaml'\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.Equal(t, data, string(out), "the quoted value was rewritten")
	}

	var block strings.Builder
	block.WriteString("info:\n  description: |\n")
	for index := 0; index < 3000; index++ {
		fmt.Fprintf(&block, "    # !include:child-%d.yaml\n", index)
	}
	data := block.String()
	out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Equal(t, data, string(out), "the block scalar was rewritten")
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
		"a: [\n  'x,',\n]\n# !include:" + childPath + "\nname: 'n'\n",
		"raw: |\n  GET /?a[=1\ndescription: Blind SQLi, ' OR SLEEP(5)\n# !include:" + childPath + "\nname: 'n'\n",
	} {
		out, err := PreProcess([]byte(data), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, data)
		require.NotContains(t, string(out), "!include:", data)
		require.Contains(t, string(out), "- value", data)
	}
}
