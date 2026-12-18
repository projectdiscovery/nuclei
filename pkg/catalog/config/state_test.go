package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReadTemplatesConfigMigratesLegacyState(t *testing.T) {
	dir := t.TempDir()
	configDir := filepath.Join(dir, "config")
	stateDir := filepath.Join(dir, "state")
	// Keep a backslash in the path so JSON escaping is exercised on all platforms.
	legacyRoot := filepath.Join(dir, `legacy\templates`)
	legacyState, err := json.Marshal(map[string]string{
		"nuclei-templates-directory": legacyRoot,
		"nuclei-templates-version":   "v1.2.3",
		"nuclei-ignore-hash":         "legacy-local-hash",
		"nuclei-latest-ignore-hash":  "legacy-remote-hash",
	})
	if err != nil {
		t.Fatalf("marshal legacy state: %v", err)
	}
	writeTestFile(t, filepath.Join(configDir, legacyTemplatesConfigFileName), legacyState, 0o600)

	cfg := &Config{configDir: configDir, stateDir: stateDir}
	if err := cfg.ReadTemplatesConfig(); err != nil {
		t.Fatalf("read templates state: %v", err)
	}
	if cfg.TemplatesDirectory != legacyRoot {
		t.Fatalf("root = %q, want %q", cfg.TemplatesDirectory, legacyRoot)
	}
	if cfg.TemplateVersion != "v1.2.3" {
		t.Fatalf("template version = %q, want v1.2.3", cfg.TemplateVersion)
	}
	if cfg.NucleiIgnoreHash != "" {
		t.Fatalf("local ignore hash = %q, want empty", cfg.NucleiIgnoreHash)
	}
	if cfg.LatestNucleiIgnoreHash != "" {
		t.Fatalf("remote ignore hash = %q, want empty", cfg.LatestNucleiIgnoreHash)
	}
	cfg.NucleiIgnoreHash = "current-local-hash"
	cfg.LatestNucleiIgnoreHash = "current-remote-hash"
	if err := cfg.WriteTemplatesConfig(); err != nil {
		t.Fatalf("rewrite templates state: %v", err)
	}

	statePath := filepath.Join(stateDir, TemplatesStateFileName)
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat migrated state: %v", err)
	}
	if got := info.Mode().Perm(); runtime.GOOS != "windows" && got != 0o600 {
		t.Fatalf("state mode = %o, want 600", got)
	}
	state, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read migrated state: %v", err)
	}
	if strings.Contains(string(state), "nuclei-ignore-hash") {
		t.Fatalf("migrated state persisted local ignore hash: %s", state)
	}
	if strings.Contains(string(state), "nuclei-latest-ignore-hash") {
		t.Fatalf("migrated state persisted remote ignore hash: %s", state)
	}
	if _, err := os.Stat(filepath.Join(configDir, legacyTemplatesConfigFileName)); err != nil {
		t.Fatalf("legacy state was removed: %v", err)
	}
}

func TestReadTemplatesConfigDoesNotHideCorruptState(t *testing.T) {
	dir := t.TempDir()
	configDir := filepath.Join(dir, "config")
	stateDir := filepath.Join(dir, "state")
	writeTestFile(t, filepath.Join(configDir, legacyTemplatesConfigFileName), []byte(`{"nuclei-templates-directory":"legacy"}`), 0o600)
	writeTestFile(t, filepath.Join(stateDir, TemplatesStateFileName), []byte(`{"nuclei-templates-directory":`), 0o600)

	cfg := &Config{configDir: configDir, stateDir: stateDir}
	err := cfg.ReadTemplatesConfig()
	if err == nil {
		t.Fatal("expected corrupt new state to fail")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt state reported as missing: %v", err)
	}
	if cfg.TemplatesDirectory == "legacy" {
		t.Fatal("corrupt new state fell back to legacy state")
	}
}

func TestReadTemplatesConfigIgnoresLegacyRootSource(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	root := filepath.Join(dir, "system", BinaryName, NucleiTemplatesDirName)
	state, err := json.Marshal(map[string]string{
		"nuclei-templates-directory":        root,
		"nuclei-templates-directory-source": "xdg-system",
		"nuclei-templates-version":          "v1.2.3",
	})
	if err != nil {
		t.Fatalf("marshal templates state: %v", err)
	}
	statePath := filepath.Join(stateDir, TemplatesStateFileName)
	writeTestFile(t, statePath, state, 0o600)

	cfg := &Config{stateDir: stateDir, configDir: filepath.Join(dir, "config")}
	if err := cfg.ReadTemplatesConfig(); err != nil {
		t.Fatalf("read templates state: %v", err)
	}
	if cfg.TemplatesDirectory != root {
		t.Fatalf("root = %q, want %q", cfg.TemplatesDirectory, root)
	}
	if cfg.TemplateVersion != "v1.2.3" {
		t.Fatalf("template version = %q, want v1.2.3", cfg.TemplateVersion)
	}

	if err := cfg.WriteTemplatesConfig(); err != nil {
		t.Fatalf("rewrite templates state: %v", err)
	}
	rewritten, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read rewritten templates state: %v", err)
	}
	if strings.Contains(string(rewritten), "nuclei-templates-directory-source") {
		t.Fatalf("rewritten state retained legacy root source: %s", rewritten)
	}
}

func writeTestFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create test directory: %v", err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write test file: %v", err)
	}
}

func TestReloadTemplateVersion(t *testing.T) {
	newConfig := func(t *testing.T, templatesDir string) *Config {
		t.Helper()
		cfg := &Config{stateDir: t.TempDir()}
		cfg.setTemplatesDir(templatesDir)
		return cfg
	}

	t.Run("adopts the version another process installed", func(t *testing.T) {
		templatesDir := t.TempDir()
		cfg := newConfig(t, templatesDir)
		other := &Config{stateDir: cfg.stateDir, TemplateVersion: "v2.0.0"}
		other.setTemplatesDir(templatesDir)
		if err := other.WriteTemplatesConfig(); err != nil {
			t.Fatalf("write templates state: %v", err)
		}

		if err := cfg.ReloadTemplateVersion(); err != nil {
			t.Fatalf("reload templates version: %v", err)
		}
		if cfg.TemplateVersion != "v2.0.0" {
			t.Fatalf("template version = %q, want v2.0.0", cfg.TemplateVersion)
		}
	})

	t.Run("ignores state of another templates directory", func(t *testing.T) {
		cfg := newConfig(t, t.TempDir())
		cfg.TemplateVersion = "v1.0.0"
		other := &Config{stateDir: cfg.stateDir, TemplateVersion: "v2.0.0"}
		other.setTemplatesDir(t.TempDir())
		if err := other.WriteTemplatesConfig(); err != nil {
			t.Fatalf("write templates state: %v", err)
		}

		if err := cfg.ReloadTemplateVersion(); err != nil {
			t.Fatalf("reload templates version: %v", err)
		}
		if cfg.TemplateVersion != "v1.0.0" {
			t.Fatalf("template version = %q, want v1.0.0", cfg.TemplateVersion)
		}
	})

	t.Run("keeps the loaded version without state", func(t *testing.T) {
		cfg := newConfig(t, t.TempDir())
		cfg.TemplateVersion = "v1.0.0"

		if err := cfg.ReloadTemplateVersion(); err != nil {
			t.Fatalf("reload templates version: %v", err)
		}
		if cfg.TemplateVersion != "v1.0.0" {
			t.Fatalf("template version = %q, want v1.0.0", cfg.TemplateVersion)
		}
	})

	t.Run("adopts the version written through the other name of a symlink", func(t *testing.T) {
		templatesDir := t.TempDir()
		link := filepath.Join(t.TempDir(), "templates-link")
		if err := os.Symlink(templatesDir, link); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}

		cfg := newConfig(t, link)
		other := &Config{stateDir: cfg.stateDir, TemplateVersion: "v2.0.0"}
		other.setTemplatesDir(templatesDir)
		if err := other.WriteTemplatesConfig(); err != nil {
			t.Fatalf("write templates state: %v", err)
		}

		if err := cfg.ReloadTemplateVersion(); err != nil {
			t.Fatalf("reload templates version: %v", err)
		}
		if cfg.TemplateVersion != "v2.0.0" {
			t.Fatalf("template version = %q, want v2.0.0", cfg.TemplateVersion)
		}

		cfg.TemplateVersion = "v1.0.0"
		cfg.setTemplatesDir(templatesDir)
		writer := &Config{stateDir: cfg.stateDir, TemplateVersion: "v3.0.0"}
		writer.setTemplatesDir(link)
		if err := writer.WriteTemplatesConfig(); err != nil {
			t.Fatalf("write templates state through the link: %v", err)
		}
		if err := cfg.ReloadTemplateVersion(); err != nil {
			t.Fatalf("reload templates version: %v", err)
		}
		if cfg.TemplateVersion != "v3.0.0" {
			t.Fatalf("template version = %q, want v3.0.0", cfg.TemplateVersion)
		}
	})
}

// TestTemplateVersionConcurrentReloadAndRead is a regression test for a data
// race between runner.New reading the installed templates version
// (internal/runner/runner.go) and ReloadTemplateVersion rewriting it after
// waiting on the templates update lock. Run with -race.
func TestTemplateVersionConcurrentReloadAndRead(t *testing.T) {
	dir := t.TempDir()
	templatesDir := filepath.Join(dir, "templates")
	if err := os.MkdirAll(templatesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	state, err := json.Marshal(map[string]string{
		"nuclei-templates-directory": templatesDir,
		"nuclei-templates-version":   "v9.9.9",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.SetConfigDir(filepath.Join(dir, "config"))
	cfg.SetStateDir(filepath.Join(dir, "state"))
	// SetTemplatesDir-style side effects of SetConfigDir/SetStateDir reset the
	// templates directory, so assign it afterwards.
	cfg.TemplatesDirectory = templatesDir
	if err := os.MkdirAll(cfg.GetStateDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.GetStateDir(), TemplatesStateFileName), state, 0o600); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	// writers: one reloads from disk (the update-lock path), one persists a new
	// version (the install/update path)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(reload bool) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if reload {
						_ = cfg.ReloadTemplateVersion()
					} else if err := cfg.SetTemplatesVersion("v9.9.9"); err != nil {
						t.Errorf("set templates version: %v", err)
						return
					}
				}
			}
		}(i == 0)
	}
	// readers: what runner.New does after the fix
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if v := cfg.GetTemplateVersion(); v != "" && v != "v9.9.9" {
						t.Errorf("unexpected version %q", v)
						return
					}
				}
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// TestWriteTemplatesConfigKeepsTheRecordedRoot covers a metadata write after a
// templates symlink is retargeted: the version in memory was installed for the
// old target, so the write has to record that root rather than the target the
// path resolves to now. Otherwise the next start keeps the old version for the
// new target and the installer skips the update. An install moves the root; a
// metadata write does not.
func TestWriteTemplatesConfigKeepsTheRecordedRoot(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	for _, dir := range []string{first, second} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}

	link := filepath.Join(root, "templates")
	if err := os.Symlink(first, link); err != nil {
		t.Skipf("symlink: %v", err)
	}

	cfg := &Config{stateDir: root, configDir: root}
	cfg.setTemplatesDir(link)
	if err := cfg.SetTemplatesVersion("v1"); err != nil {
		t.Fatalf("set version: %v", err)
	}

	// The symlink is retargeted while the process runs, and the version is
	// written again for the root it was installed for.
	if err := os.Remove(link); err != nil {
		t.Fatalf("remove link: %v", err)
	}
	if err := os.Symlink(second, link); err != nil {
		t.Fatalf("relink: %v", err)
	}
	if err := cfg.WriteTemplatesConfig(); err != nil {
		t.Fatalf("write config again: %v", err)
	}

	data, err := os.ReadFile(cfg.getTemplatesConfigFilePath())
	if err != nil {
		t.Fatalf("read state: %v", err)
	}

	var state templatesState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if got, want := state.TemplatesDirectoryCanonical, CanonicalTemplatesPath(first); got != want {
		t.Fatalf("recorded root = %q, want the root the version belongs to %q", got, want)
	}
}

// TestSetTemplatesVersionRecordsTheInstalledRoot covers the other half of the
// same rule: an install writes to the templates path as it resolves now, so the
// version it records belongs to that root, even when the symlink was retargeted
// since the previous install.
func TestSetTemplatesVersionRecordsTheInstalledRoot(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	for _, dir := range []string{first, second} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}

	link := filepath.Join(root, "templates")
	if err := os.Symlink(first, link); err != nil {
		t.Skipf("symlink: %v", err)
	}

	cfg := &Config{stateDir: root, configDir: root}
	cfg.setTemplatesDir(link)
	if err := cfg.SetTemplatesVersion("v1"); err != nil {
		t.Fatalf("set version: %v", err)
	}

	if err := os.Remove(link); err != nil {
		t.Fatalf("remove link: %v", err)
	}
	if err := os.Symlink(second, link); err != nil {
		t.Fatalf("relink: %v", err)
	}
	if err := cfg.SetTemplatesVersion("v2"); err != nil {
		t.Fatalf("set version after retarget: %v", err)
	}

	data, err := os.ReadFile(cfg.getTemplatesConfigFilePath())
	if err != nil {
		t.Fatalf("read state: %v", err)
	}

	var state templatesState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if got, want := state.TemplatesDirectoryCanonical, CanonicalTemplatesPath(second); got != want {
		t.Fatalf("recorded root = %q, want the root the install wrote into %q", got, want)
	}
}

// TestSetTemplatesVersionRestoresTheRootWhenTheWriteFails covers a failed install
// commit after a retarget: the version stays the one installed for the previous
// root, so the recorded root has to go back with it rather than stay on the
// target the link now points at.
func TestSetTemplatesVersionRestoresTheRootWhenTheWriteFails(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	for _, dir := range []string{first, second} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}

	link := filepath.Join(root, "templates")
	if err := os.Symlink(first, link); err != nil {
		t.Skipf("symlink: %v", err)
	}

	cfg := &Config{stateDir: root, configDir: root}
	cfg.setTemplatesDir(link)
	if err := cfg.SetTemplatesVersion("v1"); err != nil {
		t.Fatalf("set version: %v", err)
	}
	recorded := cfg.templatesDirCanonical

	if err := os.Remove(link); err != nil {
		t.Fatalf("remove link: %v", err)
	}
	if err := os.Symlink(second, link); err != nil {
		t.Fatalf("relink: %v", err)
	}

	// A directory where the state file belongs makes the replace fail, which is
	// how a commit that cannot persist looks to the caller.
	statePath := cfg.getTemplatesConfigFilePath()
	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove state: %v", err)
	}
	if err := os.MkdirAll(statePath, 0o700); err != nil {
		t.Fatalf("block state path: %v", err)
	}

	if err := cfg.SetTemplatesVersion("v2"); err == nil {
		t.Fatal("the state write succeeded with a directory in place of the state file")
	}

	if cfg.templatesDirCanonical != recorded {
		t.Fatalf("recorded root = %q after a failed write, want the previous root %q", cfg.templatesDirCanonical, recorded)
	}
}

// TestVersionCheckDataConcurrentWithUpdateChecks is a regression test for a data
// race between the version check recording its results (WriteVersionCheckData)
// and the update decision and version read that run beside it
// (NeedsTemplateUpdate, GetTemplateVersion, both of which take the config
// lock). A string field written without the lock can be read torn, so the
// update decision can compare against a corrupt version. Run with -race.
func TestVersionCheckDataConcurrentWithUpdateChecks(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{stateDir: filepath.Join(dir, "state"), configDir: filepath.Join(dir, "config")}
	cfg.SetTemplatesDir(t.TempDir())
	cfg.TemplateVersion = "v10.2.0"

	stop := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		// alternate the version so every round records a change
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				version := "v10.1.0"
				if i%2 == 1 {
					version = "v10.1.1"
				}
				if err := cfg.WriteVersionCheckData("", "v3.0.0", version); err != nil {
					t.Errorf("write version check data: %v", err)
					return
				}
			}
		}
	}()

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if cfg.NeedsTemplateUpdate() {
						t.Error("unexpected template update decision for installed v10.2.0 and latest v10.1.x")
						return
					}
					if version := cfg.GetTemplateVersion(); version != "v10.2.0" {
						t.Errorf("template version = %q, want v10.2.0", version)
						return
					}
					if latest := cfg.GetLatestNucleiTemplatesVersion(); latest != "" && latest != "v10.1.0" && latest != "v10.1.1" {
						t.Errorf("latest template version = %q, want v10.1.0 or v10.1.1", latest)
						return
					}
				}
			}
		}()
	}

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestWriteVersionCheckDataPersistsState(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{stateDir: filepath.Join(dir, "state"), configDir: filepath.Join(dir, "config")}
	templatesDir := filepath.Join(dir, "templates")
	cfg.SetTemplatesDir(templatesDir)
	cfg.TemplateVersion = "v1.2.3"

	if err := cfg.WriteVersionCheckData("hash-1", "v3.0.0", "v2.0.0"); err != nil {
		t.Fatalf("write version check data: %v", err)
	}
	statePath := filepath.Join(cfg.stateDir, TemplatesStateFileName)
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read persisted templates state: %v", err)
	}
	var state templatesState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode persisted templates state: %v", err)
	}
	if state.TemplatesDirectory != templatesDir {
		t.Fatalf("templates directory = %q, want %q", state.TemplatesDirectory, templatesDir)
	}
	if state.TemplateVersion != "v1.2.3" {
		t.Fatalf("template version = %q, want v1.2.3", state.TemplateVersion)
	}
	if state.LatestNucleiVersion != "v3.0.0" {
		t.Fatalf("latest nuclei version = %q, want v3.0.0", state.LatestNucleiVersion)
	}
	if state.LatestNucleiTemplatesVersion != "v2.0.0" {
		t.Fatalf("latest templates version = %q, want v2.0.0", state.LatestNucleiTemplatesVersion)
	}
	if cfg.LatestNucleiIgnoreHash != "hash-1" {
		t.Fatalf("latest ignore hash = %q, want hash-1", cfg.LatestNucleiIgnoreHash)
	}

	// unchanged versions must not rewrite the state file; the ignore hash is
	// only kept in memory
	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove state file: %v", err)
	}
	if err := cfg.WriteVersionCheckData("hash-2", "v3.0.0", "v2.0.0"); err != nil {
		t.Fatalf("write unchanged version check data: %v", err)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unchanged version check rewrote state file: stat error = %v", err)
	}
	if cfg.LatestNucleiIgnoreHash != "hash-2" {
		t.Fatalf("latest ignore hash = %q, want hash-2", cfg.LatestNucleiIgnoreHash)
	}

	// empty inputs must not create a state file
	empty := &Config{stateDir: filepath.Join(dir, "empty-state"), configDir: filepath.Join(dir, "empty-config")}
	if err := empty.WriteVersionCheckData("", "", ""); err != nil {
		t.Fatalf("write empty version check data: %v", err)
	}
	if _, err := os.Stat(filepath.Join(empty.stateDir, TemplatesStateFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty version check wrote state file: stat error = %v", err)
	}
}
