package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/require"
)

func TestXDGConfigPaths(t *testing.T) {
	if got, want := defaultConfigDir(), filepath.Join(xdg.ConfigHome, BinaryName); got != want {
		t.Fatalf("default config directory = %q, want %q", got, want)
	}

	if got, want := (&Config{}).GetCacheDir(), filepath.Join(xdg.CacheHome, BinaryName); got != want {
		t.Fatalf("cache directory = %q, want %q", got, want)
	}

	if got, want := (&Config{}).GetStateDir(), filepath.Join(xdg.StateHome, BinaryName); got != want {
		t.Fatalf("state directory = %q, want %q", got, want)
	}
}

func TestSelectXDGTemplateRoot(t *testing.T) {
	t.Run("user data wins", func(t *testing.T) {
		dir := t.TempDir()
		dataHome := filepath.Join(dir, "user")
		userRoot := filepath.Join(dataHome, BinaryName, NucleiTemplatesDirName)
		if err := os.MkdirAll(userRoot, 0o700); err != nil {
			t.Fatalf("create user root: %v", err)
		}
		systemRoot := filepath.Join(dir, "system", BinaryName, NucleiTemplatesDirName)
		if err := os.MkdirAll(systemRoot, 0o755); err != nil {
			t.Fatalf("create system root: %v", err)
		}

		root, err := selectXDGTemplateRoot(dataHome, []string{filepath.Join(dir, "system")})
		if err != nil {
			t.Fatalf("select root: %v", err)
		}
		if root != userRoot {
			t.Fatalf("root = %q, want %q", root, userRoot)
		}
	})

	t.Run("first system directory wins", func(t *testing.T) {
		dir := t.TempDir()
		firstDir := filepath.Join(dir, "first")
		secondDir := filepath.Join(dir, "second")
		for _, base := range []string{firstDir, secondDir} {
			if err := os.MkdirAll(filepath.Join(base, BinaryName, NucleiTemplatesDirName), 0o755); err != nil {
				t.Fatalf("create system root: %v", err)
			}
		}

		root, err := selectXDGTemplateRoot(filepath.Join(dir, "user"), []string{firstDir, secondDir})
		if err != nil {
			t.Fatalf("select root: %v", err)
		}
		want := filepath.Join(firstDir, BinaryName, NucleiTemplatesDirName)
		if root != want {
			t.Fatalf("root = %q, want %q", root, want)
		}
	})

	t.Run("missing roots select user installation target", func(t *testing.T) {
		dataHome := filepath.Join(t.TempDir(), "user")
		root, err := selectXDGTemplateRoot(dataHome, nil)
		if err != nil {
			t.Fatalf("select root: %v", err)
		}
		want := filepath.Join(dataHome, BinaryName, NucleiTemplatesDirName)
		if root != want {
			t.Fatalf("root = %q, want %q", root, want)
		}
	})

	t.Run("relative user data home is rejected", func(t *testing.T) {
		if _, err := selectXDGTemplateRoot("relative", nil); err == nil {
			t.Fatal("relative XDG data home was accepted")
		}
	})
}

// TestCanonicalTemplatesPathResolvesSymlinkBeforeParent covers a .. that follows
// a symlink. The kernel follows the symlink before the .., so the path names the
// target's parent, not the symlink's: cleaning the path first would make two
// different directories look like one root.
func TestCanonicalTemplatesPathResolvesSymlinkBeforeParent(t *testing.T) {
	root := t.TempDir()
	linkDir := filepath.Join(root, "a")
	target := filepath.Join(root, "b", "deep")
	for _, dir := range []string{linkDir, target} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	if err := os.Symlink(target, filepath.Join(linkDir, "jump")); err != nil {
		t.Skipf("symlink: %v", err)
	}

	// Built by hand: filepath.Join cleans the .. before it is seen.
	got := CanonicalTemplatesPath(linkDir + string(filepath.Separator) + "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "x")
	want := CanonicalTemplatesPath(filepath.Join(root, "b", "x"))
	if got != want {
		t.Fatalf("path through the symlink = %q, want %q", got, want)
	}
	if other := CanonicalTemplatesPath(filepath.Join(linkDir, "x")); got == other {
		t.Fatalf("a path through the symlink resolved to the symlink's own directory")
	}
}

// TestGetTemplateDirMatchesCanonicalRoot covers the root the catalog searches
// against the root the recorded version belongs to. A symlink in the path makes
// filepath.Abs name a different directory from the one the filesystem opens, so
// the two have to resolve the same way.
func TestGetTemplateDirMatchesCanonicalRoot(t *testing.T) {
	root := t.TempDir()
	linkDir := filepath.Join(root, "a")
	target := filepath.Join(root, "b", "deep")
	for _, dir := range []string{linkDir, target} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	if err := os.Symlink(target, filepath.Join(linkDir, "jump")); err != nil {
		t.Skipf("symlink: %v", err)
	}

	// Built by hand: filepath.Join cleans the .. before it is seen.
	config := &Config{TemplatesDirectory: linkDir + string(filepath.Separator) + "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "x"}
	if got, want := config.GetTemplateDir(), CanonicalTemplatesPath(config.TemplatesDirectory); got != want {
		t.Fatalf("GetTemplateDir = %q, want the canonical root %q", got, want)
	}
}

// TestSetTemplatesDirResolvesRelativeSymlink covers the setter with a relative
// path. It has to keep the components until the symlink in front of the .. is
// resolved, or the recorded root is a directory the filesystem never opens.
func TestSetTemplatesDirResolvesRelativeSymlink(t *testing.T) {
	root := t.TempDir()
	linkDir := filepath.Join(root, "a")
	target := filepath.Join(root, "b", "deep")
	for _, dir := range []string{linkDir, target} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	if err := os.Symlink(target, filepath.Join(linkDir, "jump")); err != nil {
		t.Skipf("symlink: %v", err)
	}

	t.Chdir(root)

	config := &Config{}
	config.setTemplatesDir("a" + string(filepath.Separator) + "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "x")

	// The recorded value keeps the components as written; what has to agree is
	// the root it resolves to, which is what the version is compared against.
	want := CanonicalTemplatesPath(filepath.Join(root, "b", "x"))
	if got := CanonicalTemplatesPath(config.TemplatesDirectory); got != want {
		t.Fatalf("recorded root resolves to %q, want %q", got, want)
	}
	if got := config.GetTemplateDir(); got != want {
		t.Fatalf("GetTemplateDir = %q, want %q", got, want)
	}

	// The files the catalog writes and reads sit in the root it opens, not in
	// the spelling the path was written with, which names a directory the
	// symlink does not lead to.
	for name, path := range map[string]string{
		"index":            config.GetTemplateIndexFilePath(),
		"ignore":           config.GetActiveIgnoreFilePath(),
		"checksum":         config.GetChecksumFilePath(),
		"github providers": config.CustomGitHubTemplatesDirectory,
		"azure providers":  config.CustomAzureTemplatesDirectory,
	} {
		if got := filepath.Dir(path); got != want {
			t.Fatalf("%s path %q is under %q, want %q", name, path, got, want)
		}
	}
}

// TestGetTemplateDirKeepsADotDotName covers a directory whose name merely holds
// two dots. It is an ordinary name, so the root keeps the spelling the callers
// report their template paths against instead of being resolved as if the path
// held a parent component.
func TestGetTemplateDirKeepsADotDotName(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatalf("create %s: %v", real, err)
	}
	link := filepath.Join(root, "templates..backup")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink: %v", err)
	}

	config := &Config{}
	config.setTemplatesDir(link)

	if got := config.GetTemplateDir(); got != link {
		t.Fatalf("GetTemplateDir = %q, want the name as written %q", got, link)
	}
}

// TestIsCustomTemplateUsesTheResolvedRoot covers a public template under a root
// whose spelling holds a .. that a symlink in front of it renames. The
// containment check has to use the root the catalog opens: comparing against the
// cleaned spelling reports a public template as custom, and a custom template's
// body can end up in the output.
func TestIsCustomTemplateUsesTheResolvedRoot(t *testing.T) {
	root := t.TempDir()
	linkDir := filepath.Join(root, "a")
	target := filepath.Join(root, "b", "deep")
	for _, dir := range []string{linkDir, target} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	if err := os.Symlink(target, filepath.Join(linkDir, "jump")); err != nil {
		t.Skipf("symlink: %v", err)
	}

	t.Chdir(root)

	config := &Config{}
	config.setTemplatesDir("a" + string(filepath.Separator) + "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "x")

	publicTemplate := filepath.Join(CanonicalTemplatesPath(filepath.Join(root, "b", "x")), "http", "test.yaml")
	if config.IsCustomTemplate(publicTemplate) {
		t.Fatalf("a public template at %s is reported as custom", publicTemplate)
	}

	// A template outside the root is still custom.
	outside := filepath.Join(root, "elsewhere", "test.yaml")
	if !config.IsCustomTemplate(outside) {
		t.Fatalf("a template at %s is not reported as custom", outside)
	}

	// The same file spelled the way the root is configured, with the symlink and
	// the .. still in it, is public too: the check has to resolve it the way the
	// root is resolved, or the spelling decides the classification.
	sep := string(filepath.Separator)
	rawPublic := root + sep + "a" + sep + "jump" + sep + ".." + sep + "x" + sep + "http" + sep + "test.yaml"
	if config.IsCustomTemplate(rawPublic) {
		t.Fatalf("a public template spelled as %s is reported as custom", rawPublic)
	}

	rawOutside := root + sep + "a" + sep + "jump" + sep + ".." + sep + "elsewhere" + sep + "test.yaml"
	if !config.IsCustomTemplate(rawOutside) {
		t.Fatalf("a template spelled as %s is not reported as custom", rawOutside)
	}

	// A provider directory sits inside the root, so the same file is public to
	// the containment check and custom to the provider check. The provider check
	// has to see the resolved form too, or the spelling makes the decision.
	providerResolved := filepath.Join(config.CustomGitHubTemplatesDirectory, "owner", "repo", "test.yaml")
	if !config.IsCustomTemplate(providerResolved) {
		t.Fatalf("a provider template at %s is not reported as custom", providerResolved)
	}

	providerRaw := root + sep + "a" + sep + "jump" + sep + ".." + sep + "x" + sep + filepath.Base(config.CustomGitHubTemplatesDirectory) + sep + "owner" + sep + "repo" + sep + "test.yaml"
	if !config.IsCustomTemplate(providerRaw) {
		t.Fatalf("a provider template spelled as %s is not reported as custom", providerRaw)
	}
}

// TestIsCustomTemplateFollowsARetargetedSymlink covers a symlink retargeted
// after the root was configured. The provider directories are cached when the
// root is set, so a retarget leaves them under the old target; a provider
// template under the new one still has to be classified as custom.
func TestIsCustomTemplateFollowsARetargetedSymlink(t *testing.T) {
	root := t.TempDir()
	linkDir := filepath.Join(root, "a")
	first := filepath.Join(root, "b", "deep")
	second := filepath.Join(root, "c", "deep")
	for _, dir := range []string{linkDir, first, second} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	link := filepath.Join(linkDir, "jump")
	if err := os.Symlink(first, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(link) })

	t.Chdir(root)

	config := &Config{}
	config.setTemplatesDir("a" + string(filepath.Separator) + "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "x")

	// The symlink is retargeted after the root was configured.
	if err := os.Remove(link); err != nil {
		t.Fatalf("remove %s: %v", link, err)
	}
	if err := os.Symlink(second, link); err != nil {
		t.Fatalf("retarget %s: %v", link, err)
	}

	// The configured root resolves to R/c/x once the symlink points at R/c/deep.
	newRoot := filepath.Join(root, "c", "x")
	providerTemplate := filepath.Join(newRoot, CustomGitHubTemplatesDirName, "owner", "repo", "test.yaml")
	if !config.IsCustomTemplate(providerTemplate) {
		t.Fatalf("a provider template at %s is not reported as custom after the retarget", providerTemplate)
	}

	publicTemplate := filepath.Join(newRoot, "http", "test.yaml")
	if config.IsCustomTemplate(publicTemplate) {
		t.Fatalf("a public template at %s is reported as custom after the retarget", publicTemplate)
	}
}

// TestSetTemplatesDirCleansAPlainSpelling covers the relative spellings a user
// passes with -ud: they name the same directory as its cleaned form, and a
// listing reports its paths relative to the stored root.
func TestSetTemplatesDirCleansAPlainSpelling(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)

	want := filepath.Join(root, "templates")

	config := &Config{}
	config.setTemplatesDir("." + string(filepath.Separator) + "templates")
	require.Equal(t, want, config.TemplatesDirectory)

	config.setTemplatesDir("templates" + string(filepath.Separator))
	require.Equal(t, want, config.TemplatesDirectory)

	// A .. that follows a symlink keeps its components as written: cleaning it
	// here would name the wrong directory.
	linkDir := filepath.Join(root, "a")
	target := filepath.Join(root, "b", "deep")
	for _, dir := range []string{linkDir, target} {
		require.NoError(t, os.MkdirAll(dir, 0o700))
	}
	if err := os.Symlink(target, filepath.Join(linkDir, "jump")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	config.setTemplatesDir("a" + string(filepath.Separator) + "jump" + string(filepath.Separator) + ".." + string(filepath.Separator) + "x")
	require.Equal(t, root+string(filepath.Separator)+"a"+string(filepath.Separator)+"jump"+string(filepath.Separator)+".."+string(filepath.Separator)+"x", config.TemplatesDirectory)
	// The resolved root is compared in its own spelling: a temp directory is a
	// symlinked one on macOS, and a short name on Windows, and the resolution
	// follows both.
	require.Equal(t, CanonicalTemplatesPath(filepath.Join(root, "b", "x")), config.GetTemplateDir())
}
