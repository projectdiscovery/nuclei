package config

import (
	"crypto/md5"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestIsCustomTemplateUsesPathBoundaries(t *testing.T) {
	templatesDir := filepath.Join(t.TempDir(), "nuclei-templates")
	cfg := &Config{}
	cfg.SetTemplatesDir(templatesDir)

	tests := []struct {
		name         string
		templatePath string
		want         bool
	}{
		{
			name:         "official template",
			templatePath: filepath.Join(templatesDir, "http", "test.yaml"),
			want:         false,
		},
		{
			name:         "official template sibling prefix",
			templatePath: filepath.Join(templatesDir+"-evil", "test.yaml"),
			want:         true,
		},
		{
			name:         "custom template",
			templatePath: filepath.Join(cfg.CustomGitHubTemplatesDirectory, "owner", "repo", "test.yaml"),
			want:         true,
		},
		{
			name:         "custom template sibling prefix",
			templatePath: filepath.Join(cfg.CustomGitHubTemplatesDirectory+"-evil", "test.yaml"),
			want:         false,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			got := cfg.IsCustomTemplate(testCase.templatePath)
			if got != testCase.want {
				t.Fatalf("expected %v, got %v", testCase.want, got)
			}
		})
	}
}

func TestTemplateRootLifecycleIgnoresLegacyDiscoverySource(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "system", BinaryName, NucleiTemplatesDirName)
	stateDir := filepath.Join(dir, "state")
	state, err := json.Marshal(map[string]string{
		"nuclei-templates-directory":        root,
		"nuclei-templates-directory-source": "xdg-system",
		"nuclei-templates-version":          "v1.0.0",
	})
	if err != nil {
		t.Fatalf("marshal templates state: %v", err)
	}
	writeTestFile(t, filepath.Join(stateDir, TemplatesStateFileName), state, 0o600)

	cfg := &Config{stateDir: stateDir, configDir: filepath.Join(dir, "config")}
	if err := cfg.ReadTemplatesConfig(); err != nil {
		t.Fatalf("read templates state: %v", err)
	}
	cfg.LatestNucleiTemplatesVersion = "v99.0.0"

	if !cfg.NeedsTemplateUpdate() {
		t.Fatal("discovered root did not request an available template update")
	}
	if !cfg.IgnoreFileNeedsUpdate("changed") {
		t.Fatal("discovered root did not request a missing ignore file")
	}
	if err := cfg.WriteActiveIgnoreFile([]byte("tags: []\n")); err != nil {
		t.Fatalf("write discovered-root ignore file: %v", err)
	}
	if err := cfg.WriteTemplatesIndex(map[string]string{"id": "path"}); err != nil {
		t.Fatalf("write discovered-root template index: %v", err)
	}
	if err := cfg.SetTemplatesVersion("v2.0.0"); err != nil {
		t.Fatalf("set discovered-root template version: %v", err)
	}

	for _, customDir := range cfg.GetAllCustomTemplateDirs() {
		if filepath.Dir(customDir) != root {
			t.Fatalf("custom directory %q is not under active root %q", customDir, root)
		}
	}
}

func TestNeedsIgnoreFileUpdateUsesActiveFile(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{}
	cfg.SetTemplatesDir(root)

	contents := []byte("tags: [weak]\n")
	latestHash := fmt.Sprintf("%x", md5.Sum(contents))

	// The compatibility field must not hide a missing active file.
	cfg.NucleiIgnoreHash = latestHash
	if !cfg.IgnoreFileNeedsUpdate(latestHash) {
		t.Fatal("missing active ignore file did not require an update")
	}

	if err := os.WriteFile(cfg.GetActiveIgnoreFilePath(), contents, 0o600); err != nil {
		t.Fatalf("write active ignore file: %v", err)
	}
	// The compatibility field must not override the active file contents.
	cfg.NucleiIgnoreHash = "stale"
	if cfg.IgnoreFileNeedsUpdate(latestHash) {
		t.Fatal("matching active ignore file required an update")
	}

	if err := os.WriteFile(cfg.GetActiveIgnoreFilePath(), []byte("tags: []\n"), 0o600); err != nil {
		t.Fatalf("replace active ignore file: %v", err)
	}
	cfg.NucleiIgnoreHash = latestHash
	if !cfg.IgnoreFileNeedsUpdate(latestHash) {
		t.Fatal("modified active ignore file did not require an update")
	}

	if cfg.IgnoreFileNeedsUpdate("") {
		t.Fatal("valid active ignore file required an update without a remote hash")
	}
}

// TestSetTemplatesDirVersionFollowsRoot pins the templates version recorded in
// state to the directory it was recorded for. Pointing the config at another
// root must drop it: for a root that already exists, the installer reads a
// non-empty version as "this root is up to date" and skips the update, so the
// new root stays empty.
func TestSetTemplatesDirVersionFollowsRoot(t *testing.T) {
	dir := t.TempDir()
	recordedRoot := filepath.Join(dir, "recorded-templates")
	otherRoot := filepath.Join(dir, "other-templates")
	for _, root := range []string{recordedRoot, otherRoot} {
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatalf("create templates root: %v", err)
		}
	}

	stateDir := filepath.Join(dir, "state")
	state, err := json.Marshal(map[string]string{
		"nuclei-templates-directory":      recordedRoot,
		"nuclei-templates-version":        "v10.1.0",
		"nuclei-templates-latest-version": "v10.1.0",
	})
	if err != nil {
		t.Fatalf("marshal templates state: %v", err)
	}
	writeTestFile(t, filepath.Join(stateDir, TemplatesStateFileName), state, 0o600)

	loadConfig := func(t *testing.T) *Config {
		t.Helper()
		cfg := &Config{stateDir: stateDir, configDir: filepath.Join(dir, "config")}
		if err := cfg.ReadTemplatesConfig(); err != nil {
			t.Fatalf("read templates state: %v", err)
		}
		if cfg.TemplateVersion != "v10.1.0" {
			t.Fatalf("loaded version = %q, want v10.1.0", cfg.TemplateVersion)
		}
		return cfg
	}

	t.Run("recorded root keeps the version", func(t *testing.T) {
		cfg := loadConfig(t)
		cfg.SetTemplatesDir(recordedRoot)
		if cfg.TemplateVersion != "v10.1.0" {
			t.Fatalf("version = %q after selecting the recorded root, want v10.1.0", cfg.TemplateVersion)
		}
		if cfg.NeedsTemplateUpdate() {
			t.Fatal("recorded root with an installed version requested an update")
		}
	})

	t.Run("another root drops the version", func(t *testing.T) {
		cfg := loadConfig(t)
		cfg.SetTemplatesDir(otherRoot)
		if cfg.TemplateVersion != "" {
			t.Fatalf("version = %q after selecting another root, want empty", cfg.TemplateVersion)
		}
		if !cfg.NeedsTemplateUpdate() {
			t.Fatal("root without templates inherited the version of another root and requested no update")
		}
	})

	t.Run("another name of the recorded root keeps the version", func(t *testing.T) {
		link := filepath.Join(dir, "templates-link")
		if err := os.Symlink(recordedRoot, link); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		cfg := loadConfig(t)
		cfg.SetTemplatesDir(link)
		if cfg.TemplateVersion != "v10.1.0" {
			t.Fatalf("version = %q after selecting a symlink to the recorded root, want v10.1.0", cfg.TemplateVersion)
		}
	})
}

// TestSetTemplatesDirConcurrentRootSwitch guards the config lock around the
// templates root switch. Run with -race.
func TestSetTemplatesDirConcurrentRootSwitch(t *testing.T) {
	root := t.TempDir()
	firstAlias := root
	secondAlias := root + string(os.PathSeparator)

	cfg := &Config{
		TemplateVersion:              "v10.1.0",
		LatestNucleiTemplatesVersion: "v10.1.0",
	}
	cfg.SetTemplatesDir(firstAlias)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				cfg.SetTemplatesDir(secondAlias)
				cfg.SetTemplatesDir(firstAlias)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = cfg.NeedsTemplateUpdate()
				_ = cfg.GetTemplateVersion()
			}
		}
	}()

	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// TestSetTemplatesDirDropsVersionAfterSymlinkRetarget pins the recorded root
// to the directory the symlink pointed at when the version was written. A link
// repointed to another existing directory loses the version recorded for its
// previous target.
func TestSetTemplatesDirDropsVersionAfterSymlinkRetarget(t *testing.T) {
	setupLink := func(t *testing.T) (string, func()) {
		t.Helper()
		dir := t.TempDir()
		oldRoot := filepath.Join(dir, "templates-v1")
		newRoot := filepath.Join(dir, "templates-v2")
		for _, root := range []string{oldRoot, newRoot} {
			if err := os.MkdirAll(root, 0o755); err != nil {
				t.Fatalf("create templates root: %v", err)
			}
		}
		link := filepath.Join(dir, "templates-link")
		if err := os.Symlink(oldRoot, link); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		return link, func() {
			if err := os.Remove(link); err != nil {
				t.Fatalf("remove templates link: %v", err)
			}
			if err := os.Symlink(newRoot, link); err != nil {
				t.Fatalf("retarget templates link: %v", err)
			}
		}
	}

	t.Run("selected root after retarget", func(t *testing.T) {
		link, retarget := setupLink(t)
		cfg := &Config{stateDir: t.TempDir()}
		cfg.SetTemplatesDir(link)
		if err := cfg.SetTemplatesVersion("v10.1.0"); err != nil {
			t.Fatalf("set templates version: %v", err)
		}

		retarget()
		cfg.SetTemplatesDir(link)
		if cfg.TemplateVersion != "" {
			t.Fatalf("version = %q after retargeting the recorded root, want empty", cfg.TemplateVersion)
		}
	})

	t.Run("state loaded after retarget", func(t *testing.T) {
		link, retarget := setupLink(t)
		stateDir := t.TempDir()
		writer := &Config{stateDir: stateDir}
		writer.SetTemplatesDir(link)
		if err := writer.SetTemplatesVersion("v10.1.0"); err != nil {
			t.Fatalf("set templates version: %v", err)
		}

		retarget()
		cfg := &Config{stateDir: stateDir}
		if err := cfg.ReadTemplatesConfig(); err != nil {
			t.Fatalf("read templates state: %v", err)
		}
		if cfg.TemplateVersion != "" {
			t.Fatalf("version = %q after loading retargeted state, want empty", cfg.TemplateVersion)
		}
		if !cfg.NeedsTemplateUpdate() {
			t.Fatal("retargeted root inherited the version of the previous target and requested no update")
		}
	})

	t.Run("reload ignores retargeted state", func(t *testing.T) {
		link, retarget := setupLink(t)
		stateDir := t.TempDir()
		writer := &Config{stateDir: stateDir}
		writer.SetTemplatesDir(link)
		if err := writer.SetTemplatesVersion("v10.1.0"); err != nil {
			t.Fatalf("set templates version: %v", err)
		}

		retarget()
		cfg := &Config{stateDir: stateDir}
		cfg.setTemplatesDir(link)
		if err := cfg.ReloadTemplateVersion(); err != nil {
			t.Fatalf("reload templates version: %v", err)
		}
		if cfg.TemplateVersion != "" {
			t.Fatalf("reloaded version = %q from retargeted state, want empty", cfg.TemplateVersion)
		}
	})
}
