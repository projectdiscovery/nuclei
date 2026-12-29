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

// TestPreProcessIncludesYmlFile guards the extension check: nuclei loads both
// .yaml and .yml templates, so a directive naming a .yml file must expand the
// same way. The pattern used to require a literal ".yaml" suffix, so the
// directive stayed in the output as a comment and the template loaded without
// the payloads it asked for.
func TestPreProcessIncludesYmlFile(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	grandchildPath := filepath.Join(dir, "grandchild.yaml")
	require.NoError(t, os.WriteFile(grandchildPath, []byte("  second:\n    - other\n"), 0o600))
	childPath := filepath.Join(dir, "child.yml")
	childContent := fmt.Sprintf("payloads:\n  name:\n    - value\n  # !include:%s\n", grandchildPath)
	require.NoError(t, os.WriteFile(childPath, []byte(childContent), 0o600))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", childPath)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "# !include:")
	require.Contains(t, string(out), "payloads:")
	require.Contains(t, string(out), "- value")
	// the directive inside the included .yml file is expanded as well, so a
	// .yml include keeps the nested, circular and depth checks
	require.Contains(t, string(out), "second:")
	require.Contains(t, string(out), "- other")
}

// TestPreProcessAcceptsDirectiveSpellings guards the directive pattern: the
// include used to be recognised only when the comment marker, one space and the
// word !include were spelled exactly that way, so "#!include:" or an extra
// space silently did nothing at all.
func TestPreProcessAcceptsDirectiveSpellings(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	for _, spelling := range []string{
		"# !include:%s\n",
		"#!include:%s\n",
		"#  !include:%s\n",
		"#\t!include:%s\n",
		"  # !include:%s\n",
		"# !include:%s   \n",
	} {
		directive := fmt.Sprintf(spelling, childPath)
		out, err := PreProcess([]byte(directive+"id: root\n"), filepath.Join(dir, "root.yaml"))
		require.NoErrorf(t, err, "directive %q", directive)
		require.NotContainsf(t, string(out), "!include:", "directive %q left in output: %s", directive, string(out))
		require.Containsf(t, string(out), "- value", "directive %q did not expand: %s", directive, string(out))
	}
}

// TestPreProcessLeavesDirectiveTextInValuesAlone guards the anchoring: the
// directive used to be matched anywhere in the file, so a template whose value
// merely mentions the directive text had that value rewritten and the included
// file's lines spliced into it.
func TestPreProcessLeavesDirectiveTextInValuesAlone(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	source := fmt.Sprintf("id: root\ninfo:\n  description: |\n    include a file with # !include:%s in it\n", childPath)
	out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Equal(t, source, string(out))
}

// TestPreProcessErrorsOnMissingInclude guards the silent-drop path: a directive
// naming a template file that is not there used to be left in the output, so a
// typo produced a template that ran without the payloads or matchers it was
// written to include.
func TestPreProcessErrorsOnMissingInclude(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing.yaml")

	_, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", missingPath)), filepath.Join(dir, "root.yaml"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not exist")
	// the error names the file it resolved to; the base name is compared because
	// a Windows path is quoted with its backslashes escaped in the message
	require.Contains(t, err.Error(), filepath.Base(missingPath))
}

// TestPreProcessKeepsNonTemplateIncludes documents the deliberate boundary: a
// directive naming something that is not a template file keeps its old meaning
// and stays as the comment it was written as.
func TestPreProcessKeepsNonTemplateIncludes(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payloads.txt")
	require.NoError(t, os.WriteFile(payloadPath, []byte("value\n"), 0o600))

	source := fmt.Sprintf("# !include:%s\nid: root\n", payloadPath)
	out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Equal(t, source, string(out))
}

// TestPreProcessIncludesPathWithSpaces guards a path that contains a space: the
// directive names the file up to its extension, so the space is part of the name
// rather than the end of it.
func TestPreProcessIncludesPathWithSpaces(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childDir := filepath.Join(dir, "shared templates")
	require.NoError(t, os.MkdirAll(childDir, 0o700))
	childPath := filepath.Join(childDir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", childPath)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "!include:")
	require.Contains(t, string(out), "- value")
}

// TestPreProcessIncludesCRLFDirective guards a template written with Windows
// line endings: the carriage return of the directive line is not part of the
// name of the file it includes.
func TestPreProcessIncludesCRLFDirective(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\r\nid: root\r\n", childPath)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "!include:")
	require.Contains(t, string(out), "- value")
}

// TestPreProcessIncludesDirectiveWithTrailingComment guards a comment written
// after the directive: the comment is not part of the name of the included file.
func TestPreProcessIncludesDirectiveWithTrailingComment(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s  # shared by every template\nid: root\n", childPath)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "!include:")
	require.Contains(t, string(out), "- value")
}

// TestPreProcessStrictSyntaxOnlyRejectsTemplateIncludes guards strict syntax
// against ordinary comments: a directive naming something that is not a
// template file is not an include, so it must not stop a template from loading
// in the default configuration.
func TestPreProcessStrictSyntaxOnlyRejectsTemplateIncludes(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payloads.txt")
	require.NoError(t, os.WriteFile(payloadPath, []byte("value\n"), 0o600))
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	StrictSyntax = true

	source := fmt.Sprintf("# !include:%s\nid: root\n", payloadPath)
	out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err, "a comment that names a non-template file stopped the template from loading")
	require.Equal(t, source, string(out))

	_, err = PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", childPath)), filepath.Join(dir, "root.yaml"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "disabled")
}

// TestPreProcessIncludesSpaceAfterDirective guards the separator after the
// colon: the space or tab between the directive and the name belongs to neither,
// so a directive written with one still names the file it was written for.
func TestPreProcessIncludesSpaceAfterDirective(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	for _, directive := range []string{
		"# !include: %s\n",
		"# !include:\t%s\n",
		"# !include:  %s\n",
	} {
		source := fmt.Sprintf(directive, childPath) + "id: root\n"
		out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
		require.NoErrorf(t, err, "directive %q", source)
		require.Containsf(t, string(out), "- value", "directive %q did not expand: %s", source, string(out))
	}
}

// TestPreProcessKeepsNonASCIISpaceInName guards what the separator trimming
// takes off: only an ASCII space or tab after the colon belongs to neither the
// directive nor the name. A name whose first character is another kind of space
// is that name, and trimming it would silently include a different file.
func TestPreProcessKeepsNonASCIISpaceInName(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "child.yaml"), []byte("marker: plain\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "\u00a0child.yaml"), []byte("marker: nonbreaking\n"), 0o600))

	out, err := PreProcess([]byte("# !include:\u00a0child.yaml\nid: root\n"), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(out), "marker: nonbreaking")
	require.NotContains(t, string(out), "marker: plain")
}

// TestPreProcessCommentAfterNameIsNotPartOfName guards a comment that mentions
// another template: the name ends at the extension, and what follows it is a
// comment, so the include expands the file that was named and not a path built
// out of the comment.
func TestPreProcessCommentAfterNameIsNotPartOfName(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s # same shape as base.yaml\nid: root\n", childPath)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "!include:")
	require.Contains(t, string(out), "- value")
}

// TestPreProcessCommentDoesNotMakeAnInclude guards a comment that mentions a
// template file: it does not turn a directive for another kind of file into an
// include, so in the default strict-syntax configuration the template still
// loads.
func TestPreProcessCommentDoesNotMakeAnInclude(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "payloads.txt")
	require.NoError(t, os.WriteFile(payloadPath, []byte("value\n"), 0o600))

	StrictSyntax = true

	for _, source := range []string{
		fmt.Sprintf("# !include:%s # replaces payloads.yml\nid: root\n", payloadPath),
		"# !include:data.yml.txt\nid: root\n",
	} {
		out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
		require.NoErrorf(t, err, "directive %q stopped the template from loading", source)
		require.Equal(t, source, string(out))
	}
}

// TestPreProcessIncludesPathWithHash guards a name that carries a '#' of its
// own: only a '#' that follows a space and is followed by one, or that comes
// after a name that already ends in a template extension, starts a comment.
func TestPreProcessIncludesPathWithHash(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childDir := filepath.Join(dir, "parts #1")
	require.NoError(t, os.MkdirAll(childDir, 0o700))
	childPath := filepath.Join(childDir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	out, err := PreProcess([]byte(fmt.Sprintf("# !include:%s\nid: root\n", childPath)), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "!include:")
	require.Contains(t, string(out), "- value")
}

// TestPreProcessRejectsDirectiveAfterAStructureMarker guards a directive that
// shares its line with a list dash or a mapping key: the text there is a
// comment, so the include cannot be expanded where it stands. It used to be
// expanded with the marker as the per-line prefix, and dropping it silently
// loads a template with a null value where the included content was asked for.
func TestPreProcessRejectsDirectiveAfterAStructureMarker(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.yaml")
	require.NoError(t, os.WriteFile(usersPath, []byte("admin\nroot\n"), 0o600))

	for _, source := range []string{
		fmt.Sprintf("user:\n  - # !include:%s\n", usersPath),
		fmt.Sprintf("user: # !include:%s\n", usersPath),
	} {
		_, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
		require.Errorf(t, err, "directive in %q was not reported", source)
		require.Contains(t, err.Error(), "must be on a line of its own")
	}
}

// TestHasIncludesMatchesDirectivesThatPreprocessingReports guards the check
// callers use to decide whether signing is refused and whether a template that
// is not a local file carries a directive: an inline directive that PreProcess
// rejects has to count too, while directive text in a value or a non-template
// name does not.
func TestHasIncludesMatchesDirectivesThatPreprocessingReports(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	usersPath := filepath.Join(dir, "users.yaml")
	for _, source := range []string{
		fmt.Sprintf("user:\n  - # !include:%s\n", usersPath),
		fmt.Sprintf("user: # !include:%s\n", usersPath),
	} {
		data := []byte(source)
		require.True(t, HasIncludes(data), source)
		_, err := PreProcess(data, filepath.Join(dir, "root.yaml"))
		require.Error(t, err, source)
	}

	for _, source := range []string{
		"user: # !include:notes.txt\n",
		"info:\n  description: |\n    # !include:notes.yaml\n",
		"info:\n  description: \"# !include:notes.yaml\"\n",
		"info:\n  description: use # !include:notes.yaml\n",
		"# !include:notes.txt\n",
	} {
		require.False(t, HasIncludes([]byte(source)), source)
	}
}

// TestPreProcessLeavesDirectiveTextAfterAKeyAlone keeps the case that is text
// rather than a directive: a comment after a value is not a marker followed by
// a directive, and it stays where it is.
func TestPreProcessLeavesDirectiveTextAfterAKeyAlone(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	source := fmt.Sprintf("info:\n  description: use # !include:%s in a value\n", childPath)
	out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Equal(t, source, string(out))
}

// TestPreProcessExpandsADirectiveAfterAUTF8BOM guards a directive written on the
// first line of a file an editor saved with a byte order mark: the marker is not
// part of the line, so the directive still names a file and is expanded.
func TestPreProcessExpandsADirectiveAfterAUTF8BOM(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	child := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(child, []byte("tags: x\n"), 0o600))

	source := append([]byte{0xEF, 0xBB, 0xBF}, []byte(fmt.Sprintf("# !include:%s\nid: root\n", child))...)
	output, err := PreProcess(source, filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(output), "tags: x")
	require.NotContains(t, string(output), "# !include:")
}

// TestPreProcessLeavesDirectiveTextInsideABlockScalar guards the text of a value:
// a directive written inside a block scalar is part of the value, so it is
// neither expanded nor refused as a directive that shares its line.
func TestPreProcessLeavesDirectiveTextInsideABlockScalar(t *testing.T) {
	restoreStrictSyntax(t)

	dir := t.TempDir()
	source := "id: root\ninfo:\n  description: |\n    usage: # !include:missing.yaml\n    # !include:missing.yaml\n"
	output, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(output), "usage: # !include:missing.yaml")
	require.Contains(t, string(output), "    # !include:missing.yaml")
}

// TestPreProcessExpandsADirectiveAfterABlockScalarKey guards the parent column of
// a block scalar opened on a mapping key inside a list item: taking the column of
// the dash marked every later line of the item as scalar text, so a real include
// directive among the item's sibling keys was dropped without a word.
func TestPreProcessExpandsADirectiveAfterABlockScalarKey(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "args.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	source := fmt.Sprintf("javascript:\n  - code: |\n      Export(1);\n    # !include:%s\n  matchers: []\n", childPath)
	out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "!include:", "the directive was left unexpanded")
	require.Contains(t, string(out), "- value", "the include was not expanded")
}

// TestPreProcessLeavesADirectiveInABareListItemScalarAlone guards the "- |" form
// used for raw requests: the body is a block scalar too, so directive text in it
// is the request's own text and must not be expanded or refused.
func TestPreProcessLeavesADirectiveInABareListItemScalarAlone(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	source := "http:\n  - raw:\n      - |\n        POST / HTTP/1.1\n        Host: {{Hostname}}\n        # !include:notes.yml\n"
	out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Equal(t, source, string(out), "the raw request body was rewritten")
}

// TestPreProcessIncludesAnUpperCaseExtension guards the extension match: the
// loader reads a template extension without regard to case, so an include that
// names Child.YML has to expand like Child.yml. It used to be left in place as a
// comment, and the template loaded without the content it asked for.
func TestPreProcessIncludesAnUpperCaseExtension(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "Child.YML")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	out, err := PreProcess([]byte("# !include:"+childPath+"\nid: root\n"), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "# !include:")
	require.Contains(t, string(out), "- value")
}

// TestPreProcessRecursesIntoAnUpperCaseExtension guards the recursion check: a
// Child.YML include expands its own content, so a directive inside it has to
// expand as well. The check read the extension in lower case only, and the
// nested directive stayed in the output as a comment.
func TestPreProcessRecursesIntoAnUpperCaseExtension(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	grandchildPath := filepath.Join(dir, "grandchild.yaml")
	require.NoError(t, os.WriteFile(grandchildPath, []byte("  second:\n    - other\n"), 0o600))
	childPath := filepath.Join(dir, "Child.YML")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n  # !include:"+grandchildPath+"\n"), 0o600))

	out, err := PreProcess([]byte("# !include:"+childPath+"\nid: root\n"), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.NotContains(t, string(out), "# !include:", "a directive inside an upper-case include is left unexpanded")
	require.Contains(t, string(out), "second:")
	require.Contains(t, string(out), "- other")
}

// TestPreProcessExpandsAQuotedIncludeName guards the quotes around a name: a
// name written in quotes names the same file. The extension no longer ended the
// line, so the directive was not recognised at all and stayed a comment while the
// template loaded without the content it asked for.
func TestPreProcessExpandsAQuotedIncludeName(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("payloads:\n  name:\n    - value\n"), 0o600))

	for _, directive := range []string{
		`# !include:"` + childPath + `"`,
		`# !include:'` + childPath + `'`,
		`# !include:"` + childPath + `" # a note`,
	} {
		out, err := PreProcess([]byte(directive+"\nid: root\n"), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, directive)
		require.NotContains(t, string(out), "!include", directive)
		require.Contains(t, string(out), "- value", directive)
	}

	// A line that mentions the directive without naming a template file is still
	// a comment, quoted or not.
	out, err := PreProcess([]byte("# !include: \"not used here\"\nid: root\n"), filepath.Join(dir, "root.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(out), "!include")
}

// TestPreProcessSkipsATemplateWithoutADirective guards the cost of the parse
// pass, which preprocesses every template: a template with no include directive
// is returned as it is, with no line scan behind it.
func TestPreProcessSkipsATemplateWithoutADirective(t *testing.T) {
	restoreSandboxState(t)

	source := []byte("id: root\ninfo:\n  name: x\n  description: |\n    text\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n")
	out, err := PreProcess(source, "root.yaml")
	require.NoError(t, err)
	require.Equal(t, source, out)

	allocs := testing.AllocsPerRun(100, func() {
		_, _ = PreProcess(source, "root.yaml")
	})
	require.Zero(t, allocs, "a template without a directive was scanned")
}

// TestPreProcessLeavesOtherDirectiveTextAlone covers block scalars written with
// chomping or indentation indicators, and inline comments naming a file that is
// not a template: none of them is an include, so the text stays as written.
func TestPreProcessLeavesOtherDirectiveTextAlone(t *testing.T) {
	restoreSandboxState(t)

	dir := t.TempDir()
	for _, source := range []string{
		"user: # !include:notes.txt\n",
		"user:\n  - # !include:notes.txt\n",
		"a:\n  - |-\n    # !include:notes.yml\n",
		"description: >-\n  # !include:notes.yml\n",
		"description: |2+\n  # !include:notes.yml\n",
	} {
		out, err := PreProcess([]byte(source), filepath.Join(dir, "root.yaml"))
		require.NoError(t, err, source)
		require.Equal(t, source, string(out), source)
	}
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
