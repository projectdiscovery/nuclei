package disk

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

// TestFindGlobPathMatchesUsesCanonicalContainment ensures that when an
// absPath shares a lexical prefix with templatesDirectory but is not actually
// inside it (a sibling-prefix path), the embedded-FS lookup does NOT silently
// strip part of the prefix and resolve into the templates root.
func TestFindGlobPathMatchesUsesCanonicalContainment(t *testing.T) {
	// Build a small in-memory FS that simulates an embedded templates tree
	// and a sibling tree. fs.Glob is rooted at the FS root, so the test
	// asserts that with the buggy prefix-trim a sibling-prefix glob would
	// match the in-bounds entry; with the fix it does not.
	memFS := fstest.MapFS{
		"http/test.yaml":      {Data: []byte("legit")},
		"http-evil/test.yaml": {Data: []byte("sibling")},
	}

	templatesDir := filepath.Join(t.TempDir(), "templates")

	cat := NewFSCatalog(memFS, templatesDir)

	// Glob for siblings of templatesDir (the previous TrimPrefix would have
	// silently aliased "/.../templates-evil/*.yaml" into "-evil/*.yaml" and
	// then collapsed to a glob with no leading separator that ran against
	// memFS root — observable as confused matches in production code paths
	// that rely on this method).
	sibling := templatesDir + "-evil"
	matches, err := cat.findGlobPathMatches(filepath.Join(sibling, "*.yaml"), map[string]struct{}{})
	require.NoError(t, err)
	// Whatever the glob produces, it must NOT include the in-bounds
	// http/test.yaml from inside the templates directory.
	for _, m := range matches {
		require.NotContains(t, m, "http/test.yaml",
			"sibling-prefix glob must not alias into the templates root")
	}
}

// TestFindGlobPathMatchesResolvesContainedPath ensures a glob inside the
// templates directory resolves against the embedded FS.
func TestFindGlobPathMatchesResolvesContainedPath(t *testing.T) {
	memFS := fstest.MapFS{
		"http/test.yaml": {Data: []byte("legit")},
	}

	templatesDir := filepath.Join(t.TempDir(), "templates")
	cat := NewFSCatalog(memFS, templatesDir)

	// A glob that lives inside templatesDir resolves correctly via the
	// canonical relative path (no surprises from the rewrite).
	matches, err := cat.findGlobPathMatches(filepath.Join(templatesDir, "http", "*.yaml"), map[string]struct{}{})
	require.NoError(t, err)
	require.Equal(t, []string{"http/test.yaml"}, matches)
}

// TestGetTemplatesPathKnownConfigFiles ensures that only exact known config
// file names are skipped, and templates whose names merely contain one (e.g.
// cves.json.yaml) are still loaded.
func TestGetTemplatesPathKnownConfigFiles(t *testing.T) {
	templatesDir := t.TempDir()
	httpDir := filepath.Join(templatesDir, "http")
	require.NoError(t, os.MkdirAll(httpDir, 0755))

	template := filepath.Join(httpDir, "cves.json.yaml")
	for _, f := range []string{
		template,
		filepath.Join(templatesDir, "cves.json"),
		filepath.Join(templatesDir, "contributors.json"),
		filepath.Join(templatesDir, "TEMPLATES-STATS.json"),
	} {
		require.NoError(t, os.WriteFile(f, []byte("id: test"), 0644))
	}

	cat := NewCatalog(templatesDir)

	t.Run("direct path", func(t *testing.T) {
		paths, errs := cat.GetTemplatesPath([]string{template})
		require.Empty(t, errs)
		require.Equal(t, []string{template}, paths)
	})

	t.Run("directory traversal", func(t *testing.T) {
		paths, errs := cat.GetTemplatesPath([]string{templatesDir})
		require.Empty(t, errs)
		require.Equal(t, []string{template}, paths)
	})

	t.Run("config file is skipped", func(t *testing.T) {
		paths, errs := cat.GetTemplatesPath([]string{filepath.Join(templatesDir, "cves.json")})
		require.Empty(t, errs)
		require.Empty(t, paths)
	})
}

// canonicalTempDir returns a temp dir with symlinks and short names resolved
// (macOS /var -> /private/var, Windows 8.3 names), the spelling the working
// directory is reported in, which relative wildcard results use.
func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

func writeTemplates(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, name := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte("id: x\n"), 0o644))
	}
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	cwd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(cwd) })
}

// A wildcard in a directory name must resolve the same way for a relative
// path as for an absolute one.
func TestGetTemplatePathWildcardInDirectoryName(t *testing.T) {
	root := canonicalTempDir(t)
	writeTemplates(t, root,
		"http/cves/2021/a.yaml", "http/cves/2022/b.yaml", "http/misc/c.yaml", "http/misc/readme.md", "dns/d.yaml")
	chdir(t, root)
	cat := NewCatalog(root)

	cases := []struct {
		name    string
		pattern string
		want    []string
	}{
		{"wildcard in the middle", "http/*/c.yaml", []string{"http/misc/c.yaml"}},
		{"wildcard in two directories", "http/*/*/*.yaml", []string{"http/cves/2021/a.yaml", "http/cves/2022/b.yaml"}},
		{"wildcard in the first directory", "*/misc/c.yaml", []string{"http/misc/c.yaml"}},
		{"wildcard only in the file name", "http/cves/2021/*.yaml", []string{"http/cves/2021/a.yaml"}},
		{"wildcard in a partial directory name", "http/cve*/2022/*.yaml", []string{"http/cves/2022/b.yaml"}},
		{"trailing separator", "http/c*/", []string{"http/cves/2021/a.yaml", "http/cves/2022/b.yaml"}},
		{"no wildcard match", "http/*/missing.yaml", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cat.GetTemplatePath(tc.pattern)
			if tc.want == nil {
				require.ErrorIs(t, err, ErrNoTemplatesFound)
				return
			}
			require.NoError(t, err)
			var want []string
			for _, w := range tc.want {
				want = append(want, filepath.Join(root, filepath.FromSlash(w)))
			}
			require.ElementsMatch(t, want, got)

			// The absolute form of the same pattern gives the same templates.
			abs, err := cat.GetTemplatePath(filepath.Join(root, filepath.FromSlash(tc.pattern)))
			require.NoError(t, err)
			require.ElementsMatch(t, got, abs)
		})
	}
}

// A wildcard that matches a directory stands for the templates inside it,
// instead of listing the directory itself as a template.
func TestGetTemplatePathWildcardMatchingDirectories(t *testing.T) {
	root := canonicalTempDir(t)
	writeTemplates(t, root, "http/cves/2021/a.yaml", "http/cves/2022/b.yaml", "http/cves/top.yaml")
	chdir(t, root)
	cat := NewCatalog(root)

	got, err := cat.GetTemplatePath("http/cves/*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		filepath.Join(root, "http", "cves", "2021", "a.yaml"),
		filepath.Join(root, "http", "cves", "2022", "b.yaml"),
		filepath.Join(root, "http", "cves", "top.yaml"),
	}, got)

	got, err = cat.GetTemplatePath("http/cves/202*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		filepath.Join(root, "http", "cves", "2021", "a.yaml"),
		filepath.Join(root, "http", "cves", "2022", "b.yaml"),
	}, got)

	// A directory reached by two patterns is listed once.
	all, errs := cat.GetTemplatesPath([]string{"http/cves/*", "http/cves/2021"})
	require.Empty(t, errs)
	require.Len(t, all, 3)
}

func TestFSCatalogWildcardInDirectoryNameAndDirectories(t *testing.T) {
	memFS := fstest.MapFS{
		"http/cves/2021/a.yaml": {Data: []byte("id: a")},
		"http/misc/c.yaml":      {Data: []byte("id: c")},
		"http/misc/readme.md":   {Data: []byte("doc")},
	}
	cat := NewFSCatalog(memFS, "")

	got, err := cat.GetTemplatePath("http/*/c.yaml")
	require.NoError(t, err)
	require.Equal(t, []string{"http/misc/c.yaml"}, got)

	got, err = cat.GetTemplatePath("http/*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"http/cves/2021/a.yaml", "http/misc/c.yaml"}, got)
}

// A wildcard that expands a matched directory keeps the directory exclusions
// that plain traversal of the search root applies: files inside helpers,
// .git and .github below the search root stay excluded, while the same name
// at or above the search root does not exclude legitimate templates.
func TestGetTemplatePathWildcardPreservesDirectoryExclusions(t *testing.T) {
	root := canonicalTempDir(t)
	writeTemplates(t, root,
		"http/cves/a.yaml",
		"http/helpers/payload.yaml",
		"http/.github/workflows/b.yaml",
		"http/.git/hooks/c.yaml",
		"helpers/nested/d.yaml",
	)
	chdir(t, root)
	cat := NewCatalog(root)

	got, err := cat.GetTemplatePath("http/*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		filepath.Join(root, "http", "cves", "a.yaml"),
	}, got)

	// An excluded directory name at the search root does not exclude
	// legitimate templates below it.
	got, err = cat.GetTemplatePath("helpers/*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		filepath.Join(root, "helpers", "nested", "d.yaml"),
	}, got)
}

// A symlinked directory matched by a wildcard, or named directly, yields the
// templates below it, reported under the matched name.
func TestGetTemplatePathFollowsSymlinkedDirectory(t *testing.T) {
	root := canonicalTempDir(t)
	writeTemplates(t, root, "real/a.yaml")
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	chdir(t, root)
	cat := NewCatalog(root)

	got, err := cat.GetTemplatePath("*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		filepath.Join(root, "real", "a.yaml"),
		filepath.Join(root, "linked", "a.yaml"),
	}, got)

	// A literal symlinked directory target finds its templates too.
	got, err = cat.GetTemplatePath("linked")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		filepath.Join(root, "linked", "a.yaml"),
	}, got)
}

// On an fs.FS catalog, wildcard directory expansion applies directory
// exclusions relative to the glob's search root: an excluded directory below
// the root stays excluded, but the search root's own name (helpers, .git,
// .github) does not exclude the templates below it.
func TestFSCatalogWildcardPreservesDirectoryExclusions(t *testing.T) {
	memFS := fstest.MapFS{
		"http/cves/a.yaml":          {Data: []byte("id: a")},
		"http/helpers/payload.yaml": {Data: []byte("id: payload")},
		"helpers/nested/d.yaml":     {Data: []byte("id: d")},
		"helpers/e.yaml":            {Data: []byte("id: e")},
	}
	cat := NewFSCatalog(memFS, "")

	got, err := cat.GetTemplatePath("http/*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"http/cves/a.yaml"}, got)

	// A search root named helpers does not exclude the templates below it.
	got, err = cat.GetTemplatePath("helpers/*")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"helpers/nested/d.yaml", "helpers/e.yaml"}, got)

	// A literal directory named helpers behaves the same.
	got, err = cat.GetTemplatePath("helpers")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"helpers/nested/d.yaml", "helpers/e.yaml"}, got)

	// A whole-tree traversal still excludes helpers below the root.
	got, err = cat.GetTemplatePath("")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"http/cves/a.yaml"}, got)
}

// An absolute glob inside the templates directory of an fs.FS catalog must
// apply directory exclusions like a relative one: the search root's own name
// does not exclude what it contains, and excluded directories below it stay
// excluded.
func TestFSCatalogAbsoluteWildcardPreservesDirectoryExclusions(t *testing.T) {
	memFS := fstest.MapFS{
		"http/cves/a.yaml":          {Data: []byte("id: a")},
		"http/helpers/payload.yaml": {Data: []byte("id: payload")},
		"helpers/nested/d.yaml":     {Data: []byte("id: d")},
	}
	templatesDir := filepath.Join(t.TempDir(), "templates")
	cat := NewFSCatalog(memFS, templatesDir)

	got, err := cat.GetTemplatePath(filepath.Join(templatesDir, "helpers", "*"))
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"helpers/nested/d.yaml"}, got)

	got, err = cat.GetTemplatePath(filepath.Join(templatesDir, "http", "*"))
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"http/cves/a.yaml"}, got)
}

// A glob reached through a symlinked ancestor (macOS tempdirs live under
// /var, a symlink to /private/var) keeps the spelling it was given: a
// relative pattern anchors at the working directory, which the OS reports
// resolved, while an absolute pattern keeps its own spelling. Both
// spellings must name one template, not two.
func TestGetTemplatePathWildcardResolvesSymlinkedAncestors(t *testing.T) {
	real := t.TempDir()
	writeTemplates(t, real, "http/misc/c.yaml")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	chdir(t, link)
	cat := NewCatalog(link)

	got, errs := cat.GetTemplatesPath([]string{
		"http/*/c.yaml",
		filepath.Join(link, "http", "*", "c.yaml"),
	})
	require.Empty(t, errs)
	require.Len(t, got, 1,
		"relative and absolute globs through a symlinked ancestor must name one template")
}

// One template reached through a symlinked ancestor has one identity:
// excluding it by a wildcard while selecting it literally (and the reverse)
// must match, and listing it literally and by wildcard must not duplicate it.
func TestGetTemplatesPathSymlinkedAncestorIdentity(t *testing.T) {
	real := canonicalTempDir(t)
	writeTemplates(t, real, "http/a.yaml")
	link := filepath.Join(canonicalTempDir(t), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cat := NewCatalog(link)
	literal := filepath.Join(link, "http", "a.yaml")
	wildcard := filepath.Join(link, "http", "*.yaml")

	got, _ := cat.GetTemplatesPath([]string{literal, wildcard})
	require.Len(t, got, 1, "literal and wildcard spellings must not duplicate a template")

	sel, _ := cat.GetTemplatesPath([]string{literal})
	exc, _ := cat.GetTemplatesPath([]string{wildcard})
	require.ElementsMatch(t, sel, exc, "literal selection and wildcard exclusion must agree on the path")

	sel, _ = cat.GetTemplatesPath([]string{wildcard})
	exc, _ = cat.GetTemplatesPath([]string{literal})
	require.ElementsMatch(t, sel, exc, "wildcard selection and literal exclusion must agree on the path")
}

// The identity of every returned template needs its directory resolved. A scan
// returns thousands of templates in few directories, so each directory must
// reach the file system once per call, not once per template.
func TestGetTemplatesPathResolvesEachDirectoryOnce(t *testing.T) {
	root := canonicalTempDir(t)
	const dirs, perDir = 3, 20
	var files []string
	for d := 0; d < dirs; d++ {
		for f := 0; f < perDir; f++ {
			files = append(files, fmt.Sprintf("dir%d/t%d.yaml", d, f))
		}
	}
	writeTemplates(t, root, files...)
	cat := NewCatalog(root)

	var calls int
	original := evalSymlinks
	evalSymlinks = func(path string) (string, error) {
		calls++
		return original(path)
	}
	t.Cleanup(func() { evalSymlinks = original })

	// The same directories are listed by two definitions of one call.
	got, errs := cat.GetTemplatesPath([]string{
		filepath.Join(root, "*", "*.yaml"),
		filepath.Join(root, "dir0", "*.yaml"),
	})
	require.Empty(t, errs)
	require.Len(t, got, dirs*perDir)
	require.Equal(t, dirs, calls, "each directory must be resolved once, not once per template")

	// The cache does not outlive the call: a later call sees the file system again.
	calls = 0
	_, errs = cat.GetTemplatesPath([]string{filepath.Join(root, "dir1", "*.yaml")})
	require.Empty(t, errs)
	require.Equal(t, 1, calls)
}

// TestGetTemplatesPathReportsUnreadableDirectory covers a tree that could not
// be read completely: the templates that were found are still returned, and
// the directory that could not be read is reported instead of being dropped
// silently.
func TestGetTemplatesPathReportsUnreadableDirectory(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "visible.yaml"), []byte("id: visible"), 0o600))

	locked := filepath.Join(root, "locked")
	require.NoError(t, os.MkdirAll(locked, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(locked, "hidden.yaml"), []byte("id: hidden"), 0o600))
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() {
		_ = os.Chmod(locked, 0o755)
	})
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("directory permissions are not enforced for this user")
	}

	catalog := NewCatalog(root)
	paths, errs := catalog.GetTemplatesPath([]string{root})

	require.Contains(t, paths, filepath.Join(root, "visible.yaml"), "the templates that could be read are still returned")
	require.Contains(t, errs, root, "a directory that could not be read is reported")
}

// TestGetTemplatesPathReportsUnreadableGlobMatch covers the same failure when
// the tree is reached through a glob: the matches that could be read are
// returned and the glob reports what it could not.
func TestGetTemplatesPathReportsUnreadableGlobMatch(t *testing.T) {
	root := t.TempDir()
	open := filepath.Join(root, "open")
	require.NoError(t, os.MkdirAll(open, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(open, "visible.yaml"), []byte("id: visible"), 0o600))

	locked := filepath.Join(root, "locked")
	require.NoError(t, os.MkdirAll(locked, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(locked, "hidden.yaml"), []byte("id: hidden"), 0o600))
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() {
		_ = os.Chmod(locked, 0o755)
	})
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("directory permissions are not enforced for this user")
	}

	glob := filepath.Join(root, "*")
	paths, errs := NewCatalog(root).GetTemplatesPath([]string{glob})

	require.Contains(t, paths, filepath.Join(open, "visible.yaml"))
	require.Contains(t, errs, glob, "a glob match that could not be read is reported")
}

// TestGetTemplatesPathSkipsExcludedDirectories covers a directory templates are
// never loaded from: its read errors are not the gate's business, so the walk
// skips it instead of failing -validate on a tree it could read completely for
// every template that exists.
func TestGetTemplatesPathSkipsExcludedDirectories(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "visible.yaml"), []byte("id: visible"), 0o600))

	for _, name := range []string{".git", "helpers"} {
		excluded := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(excluded, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(excluded, "hidden.yaml"), []byte("id: hidden"), 0o600))
		require.NoError(t, os.Chmod(excluded, 0o000))
		t.Cleanup(func() {
			_ = os.Chmod(excluded, 0o755)
		})
	}
	if _, err := os.ReadDir(filepath.Join(root, ".git")); err == nil {
		t.Skip("directory permissions are not enforced for this user")
	}

	catalog := NewCatalog(root)
	for _, target := range []string{root, filepath.Join(root, "*")} {
		paths, errs := catalog.GetTemplatesPath([]string{target})
		require.Equal(t, []string{filepath.Join(root, "visible.yaml")}, paths)
		require.Empty(t, errs, "an unreadable excluded directory is not reported for %s", target)
	}
}

// A directory can be visible to stat and glob even when it cannot be listed.
type blockedDirFS struct{ fstest.MapFS }

func (f blockedDirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == "root/helpers" {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrPermission}
	}
	return f.MapFS.ReadDir(name)
}

func TestEmbeddedGlobSkipsExcludedMatchedDirectories(t *testing.T) {
	catalog := NewFSCatalog(blockedDirFS{fstest.MapFS{
		"root/helpers/hidden.yaml":   {},
		"root/visible/template.yaml": {},
	}}, "")
	paths, errs := catalog.GetTemplatesPath([]string{"root/*"})
	require.Equal(t, []string{"root/visible/template.yaml"}, paths)
	require.Empty(t, errs)

	_, errs = catalog.GetTemplatesPath([]string{"root/helpers"})
	require.Contains(t, errs, "root/helpers", "an explicitly requested root is walked")
}
