package yaml

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPreProcessIncludesFileAtStartOfData(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	includedPath := filepath.Join(dir, "included.yaml")
	require.NoError(t, os.WriteFile(includedPath, []byte("alpha: one\nbeta: two"), 0o600))

	var (
		output []byte
		err    error
	)
	require.NotPanics(t, func() {
		output, err = PreProcess([]byte(fmt.Sprintf("# !include:%s\nroot: true\n", includedPath)), filepath.Join(dir, "root.yaml"))
	})
	require.NoError(t, err)
	require.NotContains(t, string(output), "# !include:")
	require.Contains(t, string(output), "alpha: one\nbeta: two")
	require.Contains(t, string(output), "root: true")
}

func TestPreProcessExpandsRepeatedIncludeWithPerOccurrenceIndentation(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("key: value\nnested: true"), 0o600))

	// The same include directive appears twice at different indentation levels.
	// Each occurrence must be expanded using its own offset/indentation.
	data := []byte(fmt.Sprintf("root:\n  # !include:%s\nother:\n      # !include:%s\n", childPath, childPath))

	var (
		output []byte
		err    error
	)
	require.NotPanics(t, func() {
		output, err = PreProcess(data, filepath.Join(dir, "root.yaml"))
	})
	require.NoError(t, err)

	got := string(output)
	require.NotContains(t, got, "# !include:")
	require.Contains(t, got, "root:\n  key: value\n  nested: true")
	require.Contains(t, got, "other:\n      key: value\n      nested: true")
}

// TestPreProcessBoundsThePaddedExpansionOfIncludes guards the cost of the
// indentation: every newline of the included content becomes the indentation of
// the directive, so a deep indentation multiplies a small include.
func TestPreProcessBoundsThePaddedExpansionOfIncludes(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	leaf := filepath.Join(dir, "leaf.yaml")
	var content bytes.Buffer
	for range 4096 {
		content.WriteString("- x\n")
	}
	require.NoError(t, os.WriteFile(leaf, content.Bytes(), 0o600))

	indentation := strings.Repeat(" ", 4096)
	root := fmt.Sprintf("payloads:\n%s# !include:%s\n", indentation, leaf)
	_, err := PreProcess([]byte(root), filepath.Join(dir, "root.yaml"))
	require.ErrorContains(t, err, "expand to more than")
}

func TestPreProcessRejectsCircularInclude(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "self.yaml")
	template := []byte(fmt.Sprintf("# !include:%s\nid: self\n", templatePath))
	require.NoError(t, os.WriteFile(templatePath, template, 0o600))

	var err error
	require.NotPanics(t, func() {
		_, err = PreProcess(template, templatePath)
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "circular include")
}

func TestPreProcessRejectsExcessiveIncludeDepth(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	paths := make([]string, 40)
	for i := range paths {
		paths[i] = filepath.Join(dir, fmt.Sprintf("include-%02d.yaml", i))
	}
	for i, path := range paths {
		content := fmt.Sprintf("id: include-%02d\n", i)
		if i < len(paths)-1 {
			content = fmt.Sprintf("# !include:%s\n%s", paths[i+1], content)
		}
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}

	_, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", paths[0])), filepath.Join(dir, "root.yaml"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "maximum include depth")
}

// TestPreProcessRejectsIncludeOutsideAllowedDirs guards the include-path
// confinement: with -lfa disabled, an include resolving outside the including
// template's directory (and any template base dir) must be denied.
func TestPreProcessRejectsIncludeOutsideAllowedDirs(t *testing.T) {
	restoreSandboxState(t)

	templateDir := t.TempDir()
	outsideDir := t.TempDir()
	outsidePath := filepath.Join(outsideDir, "outside.yaml")
	require.NoError(t, os.WriteFile(outsidePath, []byte("secret: leaked"), 0o600))

	var err error
	require.NotPanics(t, func() {
		_, err = PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", outsidePath)), filepath.Join(templateDir, "root.yaml"))
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "outside the templates directory")
}

// TestPreProcessRejectsHardLinkedInclude guards against hard-link smuggling: an
// include file that lives inside an allowed directory but is a hard link to
// content elsewhere must still be denied when -lfa is disabled.
func TestPreProcessRejectsHardLinkedInclude(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.yaml")
	require.NoError(t, os.WriteFile(realPath, []byte("secret: leaked"), 0o600))

	linkedPath := filepath.Join(dir, "linked.yaml")
	if err := os.Link(realPath, linkedPath); err != nil {
		t.Skipf("hard links not supported on this platform/filesystem: %v", err)
	}

	var err error
	require.NotPanics(t, func() {
		_, err = PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", linkedPath)), filepath.Join(dir, "root.yaml"))
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "hard link")
}

func TestPreProcessRejectsSymlinkToHardLinkedInclude(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "secret.yaml")
	require.NoError(t, os.WriteFile(outsideFile, []byte("secret: leaked"), 0o600))

	linkedPath := filepath.Join(dir, "linked.yaml")
	if err := os.Link(outsideFile, linkedPath); err != nil {
		t.Skipf("hard links not supported on this platform/filesystem: %v", err)
	}
	symlinkPath := filepath.Join(dir, "sym-linked.yaml")
	if err := os.Symlink(linkedPath, symlinkPath); err != nil {
		t.Skipf("symlinks not supported in this environment: %v", err)
	}

	_, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", symlinkPath)), filepath.Join(dir, "root.yaml"))
	require.ErrorContains(t, err, "hard link")

	normalFile := filepath.Join(dir, "normal.yaml")
	require.NoError(t, os.WriteFile(normalFile, []byte("ok: true"), 0o600))
	symNormal := filepath.Join(dir, "sym-normal.yaml")
	require.NoError(t, os.Symlink(normalFile, symNormal))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", symNormal)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(out), "ok: true")
}

func restoreStrictSyntax(t *testing.T) {
	t.Helper()

	previous := StrictSyntax
	StrictSyntax = false
	t.Cleanup(func() {
		StrictSyntax = previous
	})
}

// restoreSandboxState resets the package-level preprocessing knobs to their
// sandboxed defaults (strict syntax off, local file access denied, no template
// base dir) and restores the originals on cleanup so include-confinement tests
// are isolated from each other and from global state.
func restoreSandboxState(t *testing.T) {
	t.Helper()

	previousStrict := StrictSyntax
	previousLFA := AllowLocalFileAccess
	previousProvider := TemplateBaseDirProvider

	StrictSyntax = false
	AllowLocalFileAccess = false
	TemplateBaseDirProvider = nil

	t.Cleanup(func() {
		StrictSyntax = previousStrict
		AllowLocalFileAccess = previousLFA
		TemplateBaseDirProvider = previousProvider
	})
}

// TestPreProcessBoundsTheExpansionOfIncludes guards the work one template can ask
// for: a file that includes the next one twice multiplies, and 30 levels stay
// well inside the depth limit while expanding to more than the budget.
func TestPreProcessBoundsTheExpansionOfIncludes(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	leaf := filepath.Join(dir, "leaf.yaml")
	require.NoError(t, os.WriteFile(leaf, bytes.Repeat([]byte("x"), 4096), 0o600))

	next := leaf
	for i := 11; i >= 0; i-- {
		path := filepath.Join(dir, fmt.Sprintf("include-%02d.yaml", i))
		content := fmt.Sprintf("# !include:%s\n# !include:%s\n", next, next)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		next = path
	}

	_, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", next)), filepath.Join(dir, "root.yaml"))
	require.ErrorContains(t, err, "expand to more than")
}

// TestPreProcessBoundsTheNumberOfIncludeExpansions guards the reads as well as
// the bytes: a small tree whose leaf is empty writes almost nothing, so the byte
// bound alone lets the directives multiply down to the depth limit.
func TestPreProcessBoundsTheNumberOfIncludeExpansions(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	leaf := filepath.Join(dir, "leaf.yaml")
	require.NoError(t, os.WriteFile(leaf, nil, 0o600))

	next := leaf
	for i := 12; i >= 0; i-- {
		path := filepath.Join(dir, fmt.Sprintf("include-%02d.yaml", i))
		content := fmt.Sprintf("# !include:%s\n# !include:%s\n", next, next)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		next = path
	}

	_, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", next)), filepath.Join(dir, "root.yaml"))
	require.ErrorContains(t, err, "expand more than")
}

// TestPreProcessChargesAnIncludeOncePerExpansion guards the size bound: a file
// that reaches a large wordlist through one intermediate include is charged for
// that content when it is spliced in, not at every level of the tree. Charging a
// running total across levels refused a 5 MiB wordlist behind one intermediate
// file, and the error named a size the expansion never reached.
func TestPreProcessChargesAnIncludeOncePerExpansion(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	var payload strings.Builder
	payload.WriteString("payloads:\n  words:\n")
	for i := 0; i < 400000; i++ {
		payload.WriteString("    - value-")
		payload.WriteString(strconv.Itoa(i))
		payload.WriteString("\n")
	}
	require.Greater(t, payload.Len(), 5<<20, "the payload has to be large enough to be charged twice")

	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte(payload.String()), 0o600))
	middlePath := filepath.Join(dir, "middle.yaml")
	require.NoError(t, os.WriteFile(middlePath, []byte(fmt.Sprintf("# !include:%s\n", childPath)), 0o600))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", middlePath)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(out), "value-0", "the payload did not reach the output")
}

// TestPaddedSizeCountsThePaddingAlone guards the size the expansion is charged
// for. The padding is written in place of the newline it follows, so a line grows
// by the indentation and not by the indentation plus the newline that the content
// already carries. Counting the newline twice refused valid includes well under
// the limit.
func TestPaddedSizeCountsThePaddingAlone(t *testing.T) {
	content := []byte("a\nb\nc\n")
	require.Equal(t, len(content), paddedSize(content, []byte("\n")), "an unindented directive adds nothing")
	require.Equal(t, len(content)+3*4, paddedSize(content, []byte("\n    ")))
	require.Equal(t, len(content), paddedSize(content, nil))
}

// TestPreProcessAcceptsAnIncludeJustUnderTheLimit is the same rule end to end: a
// file of 8,388,000 bytes under an unindented directive is inside the limit, and
// the newline counting used to charge it another 2,097,000 bytes and refuse it.
func TestPreProcessAcceptsAnIncludeJustUnderTheLimit(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	line := []byte("- x\n")
	lines := (maxExpandedIncludeBytes - 600) / len(line)
	content := bytes.Repeat(line, lines)
	require.Less(t, len(content), maxExpandedIncludeBytes)

	childPath := filepath.Join(dir, "big.yaml")
	require.NoError(t, os.WriteFile(childPath, content, 0o600))

	out, err := PreProcess([]byte("# !include:"+childPath+"\nid: root\n"), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	// the newline that ended the directive line stays, and the rest is the
	// content written unchanged
	require.Equal(t, len(content)+1, len(out)-len("id: root\n"))
}
