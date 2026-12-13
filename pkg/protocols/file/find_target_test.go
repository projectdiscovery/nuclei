package file

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	permissionutil "github.com/projectdiscovery/utils/permission"
)

// targetRequest compiles a file request the way a template would, with the
// options each test needs.
func targetRequest(t *testing.T, noRecursive bool, extensions []string, denyList []string) *Request {
	t.Helper()
	options := testutils.DefaultOptions
	testutils.Init(options)
	request := &Request{
		ID:          "testing-file-targets",
		MaxSize:     "1Gb",
		NoRecursive: noRecursive,
		Extensions:  extensions,
		DenyList:    denyList,
		Operators:   newMockOperator(),
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-file-targets",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts), "could not compile file request")
	return request
}

// targetTree builds a directory with two files at its top level and three more
// in subdirectories.
func targetTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub", "deep"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "other"), 0o755))
	for _, name := range []string{"top1.txt", "top2.txt", "sub/mid.txt", "sub/deep/low.txt", "other/note.txt"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("TEST"), permissionutil.TempFilePermission))
	}
	return dir
}

// collectTargets runs the request's path resolution and returns the files it
// hands to the caller, relative to base and sorted.
func collectTargets(t *testing.T, request *Request, target, base string) []string {
	t.Helper()
	got := []string{}
	err := request.getInputPaths(context.Background(), target, func(item string) error {
		rel, relErr := filepath.Rel(base, item)
		require.NoError(t, relErr)
		got = append(got, filepath.ToSlash(rel))
		return nil
	})
	require.NoError(t, err, "could not resolve input paths for %s", target)
	sort.Strings(got)
	return got
}

// A folder input with no-recursive scans the files the folder holds, without
// descending into its subdirectories.
func TestNoRecursiveScansTheGivenDirectoryOnly(t *testing.T) {
	dir := targetTree(t)
	request := targetRequest(t, true, []string{"all"}, nil)

	got := collectTargets(t, request, dir, dir)
	require.Equal(t, []string{"top1.txt", "top2.txt"}, got)
}

// A pattern is still a pattern with no-recursive: the mode limits the walk, it
// does not turn the pattern into a literal path.
func TestNoRecursiveExpandsAGlobPattern(t *testing.T) {
	dir := targetTree(t)
	request := targetRequest(t, true, []string{"all"}, nil)

	got := collectTargets(t, request, filepath.Join(dir, "*.txt"), dir)
	require.Equal(t, []string{"top1.txt", "top2.txt"}, got)
}

// A directory matched by a pattern is walked like a directory input, so
// dir/* also reaches the files inside the directories it matches.
func TestGlobWalksADirectoryItMatches(t *testing.T) {
	dir := targetTree(t)
	request := targetRequest(t, false, []string{"all"}, nil)

	got := collectTargets(t, request, filepath.Join(dir, "*"), dir)
	require.Equal(t, []string{"other/note.txt", "sub/deep/low.txt", "sub/mid.txt", "top1.txt", "top2.txt"}, got)
}

// The same pattern with no-recursive takes one level of every directory it
// matches.
func TestGlobDirectoryMatchHonoursNoRecursive(t *testing.T) {
	dir := targetTree(t)
	request := targetRequest(t, true, []string{"all"}, nil)

	got := collectTargets(t, request, filepath.Join(dir, "*"), dir)
	require.Equal(t, []string{"other/note.txt", "sub/mid.txt", "top1.txt", "top2.txt"}, got)
}

// Relative denylist rules are resolved against the directory the pattern
// names, so a denied directory stays denied for a glob input.
func TestGlobResolvesDenylistAgainstThePatternDirectory(t *testing.T) {
	dir := targetTree(t)
	request := targetRequest(t, false, []string{"all"}, []string{"sub"})

	got := collectTargets(t, request, filepath.Join(dir, "*"), dir)
	require.Equal(t, []string{"other/note.txt", "top1.txt", "top2.txt"}, got)
}

// Control: without no-recursive a folder input still scans every file below
// it, which the pattern handling must not narrow.
func TestRecursiveDirectoryScansEveryFile(t *testing.T) {
	dir := targetTree(t)
	request := targetRequest(t, false, []string{"all"}, nil)

	got := collectTargets(t, request, dir, dir)
	require.Equal(t, []string{"other/note.txt", "sub/deep/low.txt", "sub/mid.txt", "top1.txt", "top2.txt"}, got)
}

// Control: a pattern that matches nothing scans nothing and is not an error.
func TestGlobWithoutMatchesScansNothing(t *testing.T) {
	dir := targetTree(t)
	request := targetRequest(t, false, []string{"all"}, nil)

	got := collectTargets(t, request, filepath.Join(dir, "*.log"), dir)
	require.Empty(t, got)
}

// Control: a file whose name holds a bracket is still reachable by its literal
// path, even though a bracket is a glob metacharacter.
func TestLiteralFileWithGlobMetacharacterIsScanned(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "report[1].txt")
	require.NoError(t, os.WriteFile(name, []byte("TEST"), permissionutil.TempFilePermission))
	request := targetRequest(t, false, []string{"all"}, nil)

	got := collectTargets(t, request, name, dir)
	require.Equal(t, []string{"report[1].txt"}, got)
}

// A malformed glob is only an error when no file holds the literal name: a
// file called report[1.txt is valid on disk and must still be scanned.
func TestMalformedGlobNameLiteralFileIsScanned(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "report[1.txt")
	require.NoError(t, os.WriteFile(name, []byte("TEST"), permissionutil.TempFilePermission))
	request := targetRequest(t, false, []string{"all"}, nil)

	got := collectTargets(t, request, name, dir)
	require.Equal(t, []string{"report[1.txt"}, got)
}

// Control: a malformed pattern that names no existing file is still reported.
func TestMalformedGlobWithoutLiteralReturnsError(t *testing.T) {
	dir := t.TempDir()
	request := targetRequest(t, false, []string{"all"}, nil)

	err := request.getInputPaths(context.Background(), filepath.Join(dir, "missing[1.txt"), func(string) error { return nil })
	require.Error(t, err)
}
