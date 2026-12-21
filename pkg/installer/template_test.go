package installer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	fileutil "github.com/projectdiscovery/utils/file"
	osutils "github.com/projectdiscovery/utils/os"
	"github.com/stretchr/testify/require"
)

func TestTemplateInstallation(t *testing.T) {
	// test that the templates are installed correctly
	// along with necessary changes that are made
	HideProgressBar = true

	templates := []string{
		"http/cves/2024/CVE-2024-0001.yaml",
		"http/cves/2024/CVE-2024-0002.yaml",
		"http/exposures/configs/git-config.yaml",
		"dns/dns-saas-service-detection.yaml",
		"network/detection/rdp-detect.yaml",
	}
	release := fakeTemplateRelease{version: "v9.9.9", files: map[string]string{
		config.NucleiIgnoreFileName: "tags:\n  - fuzz\n",
		"README.md":                 "# nuclei-templates",
	}}
	for _, path := range templates {
		release.files[path] = "id: " + filepath.Base(path)
	}

	tm := &TemplateManager{fetchLatestRelease: release.fetch}
	dir := t.TempDir()
	cfgdir := t.TempDir()

	// set the config directory to a temporary directory
	config.DefaultConfig.SetConfigDir(cfgdir)
	// set the templates directory to a temporary directory
	templatesTempDir := filepath.Join(dir, "templates")
	config.DefaultConfig.SetTemplatesDir(templatesTempDir)

	require.NoError(t, tm.FreshInstallIfNotExists())

	for _, path := range templates {
		require.FileExists(t, filepath.Join(templatesTempDir, filepath.FromSlash(path)))
	}
	require.NoFileExists(t, filepath.Join(templatesTempDir, "README.md"), "meta files are not installed as templates")
	// every time we install templates, it should override the ignore file with latest one
	require.FileExists(t, config.DefaultConfig.GetActiveIgnoreFilePath())
	ownership, err := loadTemplateOwnership(templatesTempDir)
	require.NoError(t, err)
	require.Len(t, ownership.Files, len(templates), "fresh installation should record ownership of every installed template")
}

func TestUpdateIfOutdatedSkipsReleaseInstalledWhileWaiting(t *testing.T) {
	templatesDir := t.TempDir()
	stateDir := t.TempDir()

	// another process held the update lock and installed the latest release
	installer := &config.Config{TemplateVersion: "v2.0.0"}
	installer.SetStateDir(stateDir)
	installer.SetTemplatesDir(templatesDir)
	require.NoError(t, installer.WriteTemplatesConfig())

	// this process loaded its state before that install finished
	cfg := &config.Config{LatestNucleiTemplatesVersion: "v2.0.0", Logger: gologger.DefaultLogger}
	cfg.SetStateDir(stateDir)
	cfg.SetTemplatesDir(templatesDir)
	previousConfig := config.DefaultConfig
	config.DefaultConfig = cfg
	t.Cleanup(func() { config.DefaultConfig = previousConfig })

	tm := &TemplateManager{fetchLatestRelease: func() (templateRelease, error) {
		t.Fatal("downloaded a release another process already installed")
		return nil, nil
	}}
	require.NoError(t, tm.UpdateIfOutdated())
	require.Equal(t, "v2.0.0", cfg.TemplateVersion)
}

// TestUpdateIfOutdatedLatestChannel checks that the latest channel updates when
// the head moves, even though the release stays the same.
func TestUpdateIfOutdatedLatestChannel(t *testing.T) {
	HideProgressBar = true

	cfg := &config.Config{Logger: gologger.DefaultLogger}
	cfg.SetConfigDir(t.TempDir())
	cfg.SetTemplatesDir(filepath.Join(t.TempDir(), "templates"))
	previousConfig := config.DefaultConfig
	config.DefaultConfig = cfg
	t.Cleanup(func() { config.DefaultConfig = previousConfig })

	installed := fakeTemplateRelease{version: "v1.0.0+aaaaaaa", files: map[string]string{
		"http/old.yaml": "id: old",
	}}
	tm := &TemplateManager{Channel: TemplatesChannelLatest, fetchLatestRelease: installed.fetch}
	require.NoError(t, tm.FreshInstallIfNotExists())
	require.Equal(t, "v1.0.0+aaaaaaa", cfg.TemplateVersion)

	// the version check reports the release the installed commit is based on,
	// so the stable check alone would never update
	cfg.LatestNucleiTemplatesVersion = "v1.0.0"
	require.False(t, cfg.NeedsTemplateUpdate())

	t.Run("updates when the head moves", func(t *testing.T) {
		head := fakeTemplateRelease{version: "v1.0.0+bbbbbbb", files: map[string]string{
			"http/old.yaml": "id: old",
			"http/new.yaml": "id: new",
		}}
		tm := &TemplateManager{Channel: TemplatesChannelLatest, fetchLatestRelease: head.fetch}
		require.NoError(t, tm.UpdateIfOutdated())
		require.Equal(t, "v1.0.0+bbbbbbb", cfg.TemplateVersion)
		require.FileExists(t, filepath.Join(cfg.TemplatesDirectory, "http", "new.yaml"))
	})

	t.Run("skips the download when already at the head", func(t *testing.T) {
		head := installedTemplateRelease{fakeTemplateRelease: fakeTemplateRelease{version: "v1.0.0+bbbbbbb"}, t: t}
		tm := &TemplateManager{Channel: TemplatesChannelLatest, fetchLatestRelease: func() (templateRelease, error) {
			return head, nil
		}}
		require.NoError(t, tm.UpdateIfOutdated())
		require.Equal(t, "v1.0.0+bbbbbbb", cfg.TemplateVersion)
	})

	t.Run("returns the error when the head can't be fetched", func(t *testing.T) {
		tm := &TemplateManager{Channel: TemplatesChannelLatest, fetchLatestRelease: func() (templateRelease, error) {
			return nil, errors.New("rate limited")
		}}
		require.ErrorContains(t, tm.UpdateIfOutdated(), "rate limited")
		require.Equal(t, "v1.0.0+bbbbbbb", cfg.TemplateVersion)
	})
}

func TestIsOutdatedVersion(t *testing.T) {
	testCases := []struct {
		current  string
		latest   string
		expected bool
		desc     string
	}{
		// Test the empty latest version case (main bug fix)
		{"v10.2.7", "", false, "Empty latest version should not trigger update"},

		// Test same versions
		{"v10.2.7", "v10.2.7", false, "Same versions should not trigger update"},

		// Test outdated version
		{"v10.2.6", "v10.2.7", true, "Older version should trigger update"},

		// Test newer current version (edge case)
		{"v10.2.8", "v10.2.7", false, "Newer current version should not trigger update"},

		// Test dev versions
		{"v10.2.7-dev", "v10.2.7", false, "Dev version matching release should not trigger update"},
		{"v10.2.6-dev", "v10.2.7", true, "Outdated dev version should trigger update"},

		// Test invalid semver fallback
		{"invalid-version", "v10.2.7", true, "Invalid current version should trigger update (fallback)"},
		{"v10.2.7", "invalid-version", true, "Invalid latest version should trigger update (fallback)"},
		{"same-invalid", "same-invalid", false, "Same invalid versions should not trigger update (fallback)"},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			result := config.IsOutdatedVersion(tc.current, tc.latest)
			require.Equal(t, tc.expected, result,
				"IsOutdatedVersion(%q, %q) = %t, expected %t",
				tc.current, tc.latest, result, tc.expected)
		})
	}
}

func TestWriteTemplateOutput(t *testing.T) {
	t.Run("replaces a final symlink without modifying its target", func(t *testing.T) {
		templatesDir := t.TempDir()
		externalPath := filepath.Join(t.TempDir(), "external.yaml")
		require.NoError(t, os.WriteFile(externalPath, []byte("external"), 0o644))

		outputPath := filepath.Join(templatesDir, "official.yaml")
		if err := os.Symlink(externalPath, outputPath); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}

		_, err := writeTemplateOutput(templatesDir, outputPath, []byte("release"), 0o644)
		require.NoError(t, err)
		require.FileExists(t, outputPath)
		info, err := os.Lstat(outputPath)
		require.NoError(t, err)
		require.Zero(t, info.Mode()&os.ModeSymlink)
		contents, err := os.ReadFile(outputPath)
		require.NoError(t, err)
		require.Equal(t, "release", string(contents))
		require.FileExists(t, externalPath)
		contents, err = os.ReadFile(externalPath)
		require.NoError(t, err)
		require.Equal(t, "external", string(contents))
	})

	t.Run("rejects a parent symlink outside the templates directory", func(t *testing.T) {
		templatesDir := t.TempDir()
		externalDir := t.TempDir()
		linkedParent := filepath.Join(templatesDir, "nested")
		if err := os.Symlink(externalDir, linkedParent); err != nil {
			t.Skipf("symlinks are unavailable: %v", err)
		}

		_, err := writeTemplateOutput(templatesDir, filepath.Join(linkedParent, "official.yaml"), []byte("release"), 0o644)
		require.Error(t, err)
		require.NoFileExists(t, filepath.Join(externalDir, "official.yaml"))
	})

	t.Run("preserves permissions on an existing regular file", func(t *testing.T) {
		templatesDir := t.TempDir()
		outputPath := filepath.Join(templatesDir, "official.yaml")
		require.NoError(t, os.WriteFile(outputPath, []byte("previous"), 0o600))
		previousInfo, err := os.Stat(outputPath)
		require.NoError(t, err)

		_, err = writeTemplateOutput(templatesDir, outputPath, []byte("release"), 0o777)
		require.NoError(t, err)
		info, err := os.Stat(outputPath)
		require.NoError(t, err)
		require.Equal(t, previousInfo.Mode().Perm(), info.Mode().Perm())
	})

	t.Run("reports every directory touched by nested output creation", func(t *testing.T) {
		templatesDir := t.TempDir()
		firstParent := filepath.Join(templatesDir, "first")
		outputParent := filepath.Join(firstParent, "second")
		outputPath := filepath.Join(outputParent, "official.yaml")

		result, err := writeTemplateOutput(templatesDir, outputPath, []byte("release"), 0o644)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{templatesDir, firstParent, outputParent}, result.touchedDirectories)
	})

	t.Run("reports the parent touched by a failed replacement", func(t *testing.T) {
		templatesDir := t.TempDir()
		outputPath := filepath.Join(templatesDir, "existing-directory")
		require.NoError(t, os.Mkdir(outputPath, 0o755))

		result, err := writeTemplateOutput(templatesDir, outputPath, []byte("release"), 0o644)
		require.Error(t, err)
		require.Equal(t, []string{templatesDir}, result.touchedDirectories)
	})
}

func TestSyncTemplateOutputDirectories(t *testing.T) {
	t.Run("syncs each distinct directory once", func(t *testing.T) {
		directories := map[string]struct{}{
			t.TempDir(): {},
			t.TempDir(): {},
		}
		syncCalls := 0

		err := syncTemplateOutputDirectories(directories, func(*os.Root, string) error {
			syncCalls++
			return nil
		})
		require.NoError(t, err)
		require.Equal(t, len(directories), syncCalls)
	})

	t.Run("continues after a sync failure", func(t *testing.T) {
		directories := map[string]struct{}{
			t.TempDir(): {},
			t.TempDir(): {},
		}
		syncErr := errors.New("sync failed")
		syncCalls := 0

		err := syncTemplateOutputDirectories(directories, func(*os.Root, string) error {
			syncCalls++
			if syncCalls == 1 {
				return syncErr
			}
			return nil
		})
		require.ErrorIs(t, err, syncErr)
		require.Equal(t, len(directories), syncCalls)
	})
}

func BenchmarkWriteTemplateOutputs(b *testing.B) {
	b.Run("batched", func(b *testing.B) {
		benchmarkWriteTemplateOutputs(b, false)
	})
	b.Run("per-output-sync", func(b *testing.B) {
		benchmarkWriteTemplateOutputs(b, true)
	})
}

func benchmarkWriteTemplateOutputs(b *testing.B, syncEachOutput bool) {
	rootDir := b.TempDir()
	contents := []byte("id: benchmark\ninfo:\n  name: Benchmark\n  author: test\n  severity: info\n")
	touchedDirectories := make(map[string]struct{})
	writer, err := newTemplateOutputWriter(rootDir)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	b.ReportAllocs()
	b.ResetTimer()

	for index := 0; index < b.N; index++ {
		// releases nest templates a few directories deep, e.g. http/cves/2024
		writePath := filepath.Join(rootDir, fmt.Sprintf("protocol-%d", index%4), fmt.Sprintf("category-%d", index%16), fmt.Sprintf("group-%d", index%64), fmt.Sprintf("template-%d.yaml", index))
		outputResult, err := writer.write(writePath, contents, 0o644)
		if err != nil {
			b.Fatal(err)
		}
		for _, directory := range outputResult.touchedDirectories {
			touchedDirectories[directory] = struct{}{}
		}

		if syncEachOutput {
			output, err := os.OpenFile(writePath, os.O_RDWR, 0)
			if err != nil {
				b.Fatal(err)
			}
			syncErr := output.Sync()
			closeErr := output.Close()
			if err := errors.Join(syncErr, closeErr); err != nil {
				b.Fatal(err)
			}
		}
	}

	if err := syncTemplateOutputDirectories(touchedDirectories, syncTemplateOwnershipDirectory); err != nil {
		b.Fatal(err)
	}
}

func TestGetTemplateOutputLocationRoutesIgnoreFile(t *testing.T) {
	previousConfig := config.DefaultConfig
	templatesDir := t.TempDir()
	cfg := &config.Config{}
	cfg.SetTemplatesDir(templatesDir)
	config.DefaultConfig = cfg
	t.Cleanup(func() { config.DefaultConfig = previousConfig })

	ignoreEntry := filepath.Join(t.TempDir(), config.NucleiIgnoreFileName)
	require.NoError(t, os.WriteFile(ignoreEntry, nil, 0o600))
	info, err := os.Stat(ignoreEntry)
	require.NoError(t, err)
	rootDir, writePath := (&TemplateManager{}).getTemplateOutputLocation(templatesDir, "nuclei-templates/"+config.NucleiIgnoreFileName, info)
	require.Equal(t, templatesDir, rootDir)
	require.Equal(t, cfg.GetActiveIgnoreFilePath(), writePath)
}

func TestWriteTemplateOutputValidatesIgnoreFile(t *testing.T) {
	previousConfig := config.DefaultConfig
	templatesDir := t.TempDir()
	cfg := &config.Config{}
	cfg.SetTemplatesDir(templatesDir)
	config.DefaultConfig = cfg
	t.Cleanup(func() { config.DefaultConfig = previousConfig })

	path := cfg.GetActiveIgnoreFilePath()
	valid := []byte("tags: [weak]\n")
	require.NoError(t, os.WriteFile(path, valid, 0o600))

	_, err := writeTemplateOutput(templatesDir, path, []byte("<html>blocked</html>\n"), 0o644)
	require.Error(t, err)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, valid, got)

	payload := []byte("files: [blocked.yaml]\n")
	_, err = writeTemplateOutput(templatesDir, path, payload, 0o644)
	require.NoError(t, err)
	got, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestCommitTemplateVersionRestoresMemoryOnWriteFailure(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, os.WriteFile(stateDir, nil, 0o600))
	cfg := &config.Config{TemplateVersion: "v1.2.3"}
	cfg.SetStateDir(stateDir)

	err := commitTemplateVersion(cfg, "v2.0.0")
	require.Error(t, err)
	require.Equal(t, "v1.2.3", cfg.TemplateVersion)
}

func TestFinalizeTemplateReleaseCommitsVersionLast(t *testing.T) {
	newConfig := func(t *testing.T) *config.Config {
		t.Helper()
		configDir := t.TempDir()
		templatesDir := t.TempDir()
		cfg := &config.Config{Logger: gologger.DefaultLogger}
		cfg.SetConfigDir(configDir)
		cfg.SetTemplatesDir(templatesDir)
		require.NoError(t, os.WriteFile(cfg.GetActiveIgnoreFilePath(), []byte("ignore contents"), 0o600))
		cfg.TemplateVersion = "v1.0.0"

		previousConfig := config.DefaultConfig
		config.DefaultConfig = cfg
		t.Cleanup(func() { config.DefaultConfig = previousConfig })
		return cfg
	}

	t.Run("commits after successful finalization", func(t *testing.T) {
		cfg := newConfig(t)
		templatePath := filepath.Join(cfg.TemplatesDirectory, "official.yaml")
		require.NoError(t, os.WriteFile(templatePath, []byte("id: official\ninfo:\n  name: Official\n  author: test\n  severity: info\n"), 0644))

		tm := &TemplateManager{}
		_, err := tm.finalizeTemplateRelease(cfg, newWrittenTemplates(t, templatePath), "v2.0.0")
		require.NoError(t, err)
		require.Equal(t, "v2.0.0", cfg.TemplateVersion)
	})

	t.Run("preserves version when metadata finalization fails", func(t *testing.T) {
		cfg := newConfig(t)
		templatePath := filepath.Join(cfg.TemplatesDirectory, "official.yaml")
		require.NoError(t, os.WriteFile(templatePath, []byte("id: official\ninfo:\n  name: Official\n  author: test\n  severity: info\n"), 0644))
		require.NoError(t, os.Mkdir(cfg.GetTemplateIndexFilePath(), 0755))
		require.NoError(t, os.WriteFile(filepath.Join(cfg.GetTemplateIndexFilePath(), "keep"), []byte("keep"), 0600))

		tm := &TemplateManager{}
		_, err := tm.finalizeTemplateRelease(cfg, newWrittenTemplates(t, templatePath), "v2.0.0")
		require.Error(t, err)
		require.Equal(t, "v1.0.0", cfg.TemplateVersion)
	})
}

func TestFinalizeTemplateReleaseCommitsVersionForCRLFTemplatesRoot(t *testing.T) {
	if osutils.IsWindows() {
		t.Skip("CR and LF are not legal in Windows directory names")
	}

	templatesDir := filepath.Join(t.TempDir(), "templates\r\nbackup")
	require.NoError(t, os.MkdirAll(filepath.Join(templatesDir, "http"), 0o755))
	templatePath := filepath.Join(templatesDir, "http", "official.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: official\ninfo:\n  name: Official\n  author: test\n  severity: info\n"), 0644))

	cfg := &config.Config{Logger: gologger.DefaultLogger}
	cfg.SetConfigDir(t.TempDir())
	cfg.SetTemplatesDir(templatesDir)
	cfg.TemplateVersion = "v1.0.0"

	previousConfig := config.DefaultConfig
	config.DefaultConfig = cfg
	t.Cleanup(func() { config.DefaultConfig = previousConfig })

	tm := &TemplateManager{}
	_, err := tm.finalizeTemplateRelease(cfg, newWrittenTemplates(t, templatePath), "v2.0.0")
	require.NoError(t, err)
	require.Equal(t, "v2.0.0", cfg.TemplateVersion)

	index, err := config.GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"official": templatePath}, index)
}

func TestChecksumMapRoundTripsCommaTemplatesRoot(t *testing.T) {
	tests := []struct {
		name          string
		dirName       string
		skipOnWindows bool
	}{
		{name: "comma in templates root", dirName: "templates, backup"},
		{name: "semicolon in templates root", dirName: "templates; backup"},
		{name: "quote in templates root", dirName: `templates "backup"`, skipOnWindows: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.skipOnWindows && osutils.IsWindows() {
				t.Skip("a double quote is not a legal character in a Windows file name")
			}

			root := filepath.Join(t.TempDir(), test.dirName)
			require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
			templatePath := filepath.Join(root, "http", "indexed.yaml")
			require.NoError(t, os.WriteFile(templatePath, []byte("id: indexed\n"), 0o644))

			oldConfigDir := config.DefaultConfig.GetConfigDir()
			oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
			config.DefaultConfig.SetConfigDir(t.TempDir())
			config.DefaultConfig.SetTemplatesDir(root)
			t.Cleanup(func() {
				config.DefaultConfig.SetConfigDir(oldConfigDir)
				config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
			})

			tm := &TemplateManager{}
			checksumMap, err := tm.calculateChecksumMap(root)
			require.NoError(t, err)
			require.Contains(t, checksumMap, templatePath)
			require.NoError(t, writeChecksumMap(config.DefaultConfig, checksumMap))

			loaded, err := tm.getChecksumFromDir(root)
			require.NoError(t, err)
			require.Equal(t, checksumMap, loaded)
		})
	}
}

func TestGetChecksumFromDirPreservesLegacyCommaEntries(t *testing.T) {
	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(t.TempDir())
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	legacyPath := filepath.Join(t.TempDir(), "templates, backup", "http", "a.yaml")
	legacy := legacyPath + ",abc123;"

	tests := []struct {
		name    string
		content string
	}{
		{name: "plain legacy file", content: legacy},
		{name: "trailing newline", content: legacy + "\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(config.DefaultConfig.GetChecksumFilePath(), []byte(test.content), 0o600))

			tm := &TemplateManager{}
			loaded, err := tm.getChecksumFromDir(config.DefaultConfig.TemplatesDirectory)
			require.NoError(t, err)
			require.Equal(t, map[string]string{legacyPath: "abc123"}, loaded)
		})
	}
}

func TestGetChecksumFromDirRecomputesOnUnreadableChecksums(t *testing.T) {
	root := filepath.Join(t.TempDir(), "templates, backup")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	firstPath := filepath.Join(root, "http", "first.yaml")
	secondPath := filepath.Join(root, "http", "second.yaml")
	require.NoError(t, os.WriteFile(firstPath, []byte("id: first\n"), 0o644))
	require.NoError(t, os.WriteFile(secondPath, []byte("id: second\n"), 0o644))

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	tm := &TemplateManager{}
	expected, err := tm.calculateChecksumMap(root)
	require.NoError(t, err)

	// Two legacy records without the trailing semicolon, as an interrupted
	// in-place write leaves them.
	var legacy strings.Builder
	for path, checksum := range expected {
		if legacy.Len() > 0 {
			legacy.WriteString(";")
		}
		legacy.WriteString(path)
		legacy.WriteString(",")
		legacy.WriteString(checksum)
	}

	tests := []struct {
		name         string
		content      string
		recalculated bool
	}{
		{name: "whitespace checksum", content: " \n", recalculated: true},
		{name: "truncated legacy checksum", content: legacy.String()},
		{name: "truncated csv checksum", content: `"` + firstPath + `","` + expected[firstPath][:4], recalculated: true},
		{name: "truncated csv empty hash", content: `"` + firstPath + `",`, recalculated: true},
		{name: "truncated csv short hash", content: `"` + firstPath + `","` + expected[firstPath][:4] + `"`, recalculated: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(config.DefaultConfig.GetChecksumFilePath(), []byte(test.content), 0o600))

			loaded, err := tm.getChecksumFromDir(root)
			require.NoError(t, err)
			if test.recalculated {
				expectedAfterWrite, err := tm.calculateChecksumMap(root)
				require.NoError(t, err)
				require.Equal(t, expectedAfterWrite, loaded)
			} else {
				require.Equal(t, expected, loaded)
			}
			require.Contains(t, loaded, firstPath)
			require.Contains(t, loaded, secondPath)
		})
	}
}

func TestGetChecksumFromDirRecomputesTruncatedSemicolonCSV(t *testing.T) {
	root := filepath.Join(t.TempDir(), "templates; backup")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	firstPath := filepath.Join(root, "http", "first.yaml")
	secondPath := filepath.Join(root, "http", "second.yaml")
	require.NoError(t, os.WriteFile(firstPath, []byte("id: first\n"), 0o644))
	require.NoError(t, os.WriteFile(secondPath, []byte("id: second\n"), 0o644))

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	tm := &TemplateManager{}
	expected, err := tm.calculateChecksumMap(root)
	require.NoError(t, err)
	require.NoError(t, writeChecksumMap(config.DefaultConfig, expected))
	raw, err := os.ReadFile(config.DefaultConfig.GetChecksumFilePath())
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	require.Len(t, lines, 2)
	truncated := lines[0] + "\n" + lines[1][:strings.LastIndex(lines[1], ",")]
	require.NoError(t, os.WriteFile(config.DefaultConfig.GetChecksumFilePath(), []byte(truncated), 0o600))
	expectedAfterWrite, err := tm.calculateChecksumMap(root)
	require.NoError(t, err)

	loaded, err := tm.getChecksumFromDir(root)
	require.NoError(t, err)
	require.Equal(t, expectedAfterWrite, loaded)
}

func TestGetChecksumFromDirHandlesLegacyAndMalformedFiles(t *testing.T) {
	root := filepath.Join(t.TempDir(), "templates, backup")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	templatePath := filepath.Join(root, "http", "indexed.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: indexed\n"), 0o644))

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	tm := &TemplateManager{}
	expected, err := tm.calculateChecksumMap(root)
	require.NoError(t, err)
	hash := expected[templatePath]
	checksumFile := config.DefaultConfig.GetChecksumFilePath()

	t.Run("legacy trailing newline", func(t *testing.T) {
		raw := "/a.yaml,11111111111111111111111111111111;/b.yaml,22222222222222222222222222222222;\n"
		require.NoError(t, os.WriteFile(checksumFile, []byte(raw), 0o600))
		got, err := tm.getChecksumFromDir(root)
		require.NoError(t, err)
		require.Equal(t, map[string]string{
			"/a.yaml": "11111111111111111111111111111111",
			"/b.yaml": "22222222222222222222222222222222",
		}, got)
	})

	t.Run("legacy truncated without trailing semicolon", func(t *testing.T) {
		raw := "/a.yaml,11111111111111111111111111111111;/b.yaml,22222222222222222222222222222222"
		require.NoError(t, os.WriteFile(checksumFile, []byte(raw), 0o600))
		got, err := tm.getChecksumFromDir(root)
		require.NoError(t, err)
		require.Equal(t, map[string]string{
			"/a.yaml": "11111111111111111111111111111111",
			"/b.yaml": "22222222222222222222222222222222",
		}, got)
	})

	t.Run("legacy comma templates root", func(t *testing.T) {
		raw := templatePath + "," + hash + ";"
		require.NoError(t, os.WriteFile(checksumFile, []byte(raw), 0o600))
		got, err := tm.getChecksumFromDir(root)
		require.NoError(t, err)
		require.Equal(t, expected, got)
	})

	t.Run("malformed csv falls back to calculate", func(t *testing.T) {
		raw := "\"" + templatePath + "\"," + hash + "\n\"truncated"
		require.NoError(t, os.WriteFile(checksumFile, []byte(raw), 0o600))
		expectedWithChecksum, err := tm.calculateChecksumMap(root)
		require.NoError(t, err)
		got, err := tm.getChecksumFromDir(root)
		require.NoError(t, err)
		require.Equal(t, expectedWithChecksum, got)
	})

	t.Run("semicolon templates root round-trip", func(t *testing.T) {
		semiRoot := filepath.Join(t.TempDir(), "templates; backup")
		require.NoError(t, os.MkdirAll(filepath.Join(semiRoot, "http"), 0o755))
		semiPath := filepath.Join(semiRoot, "http", "indexed.yaml")
		require.NoError(t, os.WriteFile(semiPath, []byte("id: indexed\n"), 0o644))
		config.DefaultConfig.SetTemplatesDir(semiRoot)
		t.Cleanup(func() { config.DefaultConfig.SetTemplatesDir(root) })

		semiMap, err := tm.calculateChecksumMap(semiRoot)
		require.NoError(t, err)
		require.NoError(t, writeChecksumMap(config.DefaultConfig, semiMap))
		got, err := tm.getChecksumFromDir(semiRoot)
		require.NoError(t, err)
		require.Equal(t, semiMap, got)
	})
}

func TestCalculateChecksumMapReturnsStatError(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "http", "valid.yaml"), []byte("id: valid\n"), 0o644))

	linkedPath := filepath.Join(root, "http", "linked.yaml")
	if err := os.Symlink(filepath.Join(root, "http", "missing.yaml"), linkedPath); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	tm := &TemplateManager{}
	_, err := tm.calculateChecksumMap(root)
	require.Error(t, err)
}

func TestCalculateChecksumMap(t *testing.T) {
	tm := &TemplateManager{}
	previousTemplatesDir := config.DefaultConfig.TemplatesDirectory
	t.Cleanup(func() { config.DefaultConfig.SetTemplatesDir(previousTemplatesDir) })

	t.Run("checksums custom dir sibling prefixes", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "nuclei-checksum-custom-prefix-test-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()

		config.DefaultConfig.SetTemplatesDir(tmpDir)

		customGitHubDir := filepath.Join(tmpDir, "github")
		require.NoError(t, os.MkdirAll(customGitHubDir, 0755))
		customTemplate := filepath.Join(customGitHubDir, "custom-template.yaml")
		require.NoError(t, os.WriteFile(customTemplate, []byte(`id: custom-template
info:
  name: Custom Template
  author: test
  severity: info`), 0644))

		siblingDir := filepath.Join(tmpDir, "github-evil")
		require.NoError(t, os.MkdirAll(siblingDir, 0755))
		siblingTemplate := filepath.Join(siblingDir, "sibling-template.yaml")
		require.NoError(t, os.WriteFile(siblingTemplate, []byte(`id: sibling-template
info:
  name: Sibling Template
  author: test
  severity: info`), 0644))

		checksums, err := tm.calculateChecksumMap(tmpDir)
		require.NoError(t, err)
		require.NotContains(t, checksums, customTemplate, "custom template should be excluded")
		require.Contains(t, checksums, siblingTemplate, "custom directory sibling prefix should be checksummed")
	})

	t.Run("excludes internal temporary files from checksums", func(t *testing.T) {
		templatesDir := t.TempDir()
		config.DefaultConfig.SetTemplatesDir(templatesDir)

		templateFile := filepath.Join(templatesDir, "template.yaml")
		ownershipTemporary := filepath.Join(templatesDir, templateOwnershipFileName+".tmp-interrupted")
		retiredQuarantine := filepath.Join(templatesDir, templateOwnershipRetiredPrefix+"interrupted")
		nestedDir := filepath.Join(templatesDir, "nested")
		nestedOwnershipTemporary := filepath.Join(nestedDir, templateOwnershipFileName+".tmp-user")
		outputTemporary := filepath.Join(nestedDir, templateOutputTemporaryPrefix+strings.Repeat("a", 32))
		restoreTemporary := filepath.Join(nestedDir, templateOutputTemporaryPrefix+strings.Repeat("b", 32)+"-"+strings.Repeat("c", 32))
		restoreState := filepath.Join(templatesDir, templateOwnershipRestorePrefix+strings.Repeat("d", 64)+"-"+strings.Repeat("e", 32))
		userFileWithSimilarName := filepath.Join(nestedDir, templateOutputTemporaryPrefix+"user.yaml")
		require.NoError(t, os.Mkdir(nestedDir, 0755))
		require.NoError(t, os.WriteFile(templateFile, []byte("template"), 0644))
		require.NoError(t, os.WriteFile(ownershipTemporary, []byte("partial manifest"), 0600))
		require.NoError(t, os.WriteFile(retiredQuarantine, []byte("retired template"), 0600))
		require.NoError(t, os.WriteFile(nestedOwnershipTemporary, []byte("user file"), 0644))
		require.NoError(t, os.WriteFile(outputTemporary, []byte("interrupted write"), 0600))
		require.NoError(t, os.WriteFile(restoreTemporary, []byte("interrupted restore"), 0600))
		require.NoError(t, os.WriteFile(restoreState, nil, 0600))
		require.NoError(t, os.WriteFile(userFileWithSimilarName, []byte("user file"), 0644))

		checksums, err := tm.calculateChecksumMap(templatesDir)
		require.NoError(t, err)
		require.Contains(t, checksums, templateFile)
		require.NotContains(t, checksums, ownershipTemporary)
		require.NotContains(t, checksums, retiredQuarantine)
		require.NotContains(t, checksums, outputTemporary)
		require.NotContains(t, checksums, restoreTemporary)
		require.NotContains(t, checksums, restoreState)
		require.Contains(t, checksums, nestedOwnershipTemporary, "only root-level ownership artifacts are internal metadata")
		require.Contains(t, checksums, userFileWithSimilarName, "only names matching the complete internal write pattern are excluded")
	})
}

func TestRegenerateTemplateMetadata(t *testing.T) {
	HideProgressBar = true
	tm := &TemplateManager{}

	t.Run("creates index and checksum files", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "nuclei-metadata-test-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()

		cfgdir, err := os.MkdirTemp("", "nuclei-config-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(cfgdir)
		}()

		config.DefaultConfig.SetConfigDir(cfgdir)
		config.DefaultConfig.SetTemplatesDir(tmpDir)

		// Create template files with unique IDs
		template1 := filepath.Join(tmpDir, "template1.yaml")
		template2 := filepath.Join(tmpDir, "cves", "template2.yaml")
		require.NoError(t, os.MkdirAll(filepath.Dir(template2), 0755))

		template1Content := `id: template-one
info:
  name: Template One
  author: test
  severity: info`
		template2Content := `id: template-two
info:
  name: Template Two
  author: test
  severity: high`

		require.NoError(t, os.WriteFile(template1, []byte(template1Content), 0644))
		require.NoError(t, os.WriteFile(template2, []byte(template2Content), 0644))

		// Regenerate metadata
		_, err = tm.regenerateTemplateMetadata(config.DefaultConfig)
		require.NoError(t, err)

		// Verify index file was created
		indexPath := config.DefaultConfig.GetTemplateIndexFilePath()
		require.FileExists(t, indexPath, "template index file should be created")

		// Verify checksum file was created
		checksumPath := config.DefaultConfig.GetChecksumFilePath()
		require.FileExists(t, checksumPath, "checksum file should be created")

		// Verify index contains both templates
		index, err := config.GetNucleiTemplatesIndex()
		require.NoError(t, err)
		require.Contains(t, index, "template-one", "index should contain template-one")
		require.Contains(t, index, "template-two", "index should contain template-two")

		// Verify checksum file contains both templates
		checksums, err := tm.getChecksumFromDir(tmpDir)
		require.NoError(t, err)
		require.Contains(t, checksums, template1, "checksum should contain template1")
		require.Contains(t, checksums, template2, "checksum should contain template2")
	})

	t.Run("excludes retired templates from the regenerated index", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "nuclei-metadata-cleanup-test-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()

		cfgdir, err := os.MkdirTemp("", "nuclei-config-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(cfgdir)
		}()

		config.DefaultConfig.SetConfigDir(cfgdir)
		config.DefaultConfig.SetTemplatesDir(tmpDir)

		// Create template files
		template1 := filepath.Join(tmpDir, "kept-template.yaml")
		template2 := filepath.Join(tmpDir, "deleted-template.yaml")
		retiredTemplate := filepath.Join(tmpDir, "retired-template.yaml")

		template1Content := `id: test-template-1
info:
  name: Test Template 1
  author: test
  severity: info`
		template2Content := `id: test-template-2
info:
  name: Test Template 2
  author: test
  severity: info`
		retiredContent := `id: test-template-retired
info:
  name: Test Template Retired
  author: test
  severity: info`

		require.NoError(t, os.WriteFile(template1, []byte(template1Content), 0644))
		require.NoError(t, os.WriteFile(template2, []byte(template2Content), 0644))
		require.NoError(t, os.WriteFile(retiredTemplate, []byte(retiredContent), 0644))

		// Create initial index with all previously owned templates.
		initialIndex := map[string]string{
			"test-template-1":       template1,
			"test-template-2":       template2,
			"test-template-retired": retiredTemplate,
		}
		err = config.DefaultConfig.WriteTemplatesIndex(initialIndex)
		require.NoError(t, err)

		// Verify initial index contains all templates
		index, err := config.GetNucleiTemplatesIndex()
		require.NoError(t, err)
		require.Contains(t, index, "test-template-retired", "initial index should contain the retired template")

		// Arrange the post-reconciliation tree directly; reconciliation has dedicated coverage.
		require.NoError(t, os.Remove(template2))
		require.NoError(t, os.Remove(retiredTemplate))

		// Regenerate metadata from the arranged post-reconciliation tree.
		_, err = tm.regenerateTemplateMetadata(config.DefaultConfig)
		require.NoError(t, err)

		// The regenerated index excludes templates retired by the release.
		index, err = config.GetNucleiTemplatesIndex()
		require.NoError(t, err)
		require.NotContains(t, index, "test-template-retired", "index should not contain a retired template")
		require.Contains(t, index, "test-template-1", "index should still contain kept template")
		require.NotContains(t, index, "test-template-2", "index should not contain template that was deleted but not cleaned")
	})

	t.Run("excludes retired templates from the regenerated checksum", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "nuclei-checksum-cleanup-test-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()

		cfgdir, err := os.MkdirTemp("", "nuclei-config-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(cfgdir)
		}()

		config.DefaultConfig.SetConfigDir(cfgdir)
		config.DefaultConfig.SetTemplatesDir(tmpDir)

		// Create template files
		keptTemplate := filepath.Join(tmpDir, "kept.yaml")
		retiredTemplate := filepath.Join(tmpDir, "retired.yaml")

		templateContent := `id: test-template
info:
  name: Test Template
  author: test
  severity: info`

		require.NoError(t, os.WriteFile(keptTemplate, []byte(templateContent), 0644))
		require.NoError(t, os.WriteFile(retiredTemplate, []byte(templateContent), 0644))

		// Create initial checksum with both templates
		checksumMap, err := tm.calculateChecksumMap(tmpDir)
		require.NoError(t, err)
		err = writeChecksumMap(config.DefaultConfig, checksumMap)
		require.NoError(t, err)

		// Verify initial checksum contains both templates
		initialChecksums, err := tm.getChecksumFromDir(tmpDir)
		require.NoError(t, err)
		require.Contains(t, initialChecksums, retiredTemplate, "initial checksum should contain the retired template")

		// Arrange the post-reconciliation tree directly; reconciliation has dedicated coverage.
		require.NoError(t, os.Remove(retiredTemplate))

		// Regenerate metadata from the arranged post-reconciliation tree.
		_, err = tm.regenerateTemplateMetadata(config.DefaultConfig)
		require.NoError(t, err)

		// The regenerated checksum excludes templates retired by the release.
		checksums, err := tm.getChecksumFromDir(tmpDir)
		require.NoError(t, err)
		require.NotContains(t, checksums, retiredTemplate, "checksum should not contain a retired template")
		require.Contains(t, checksums, keptTemplate, "checksum should still contain kept template")
	})

	t.Run("reconciles ownership before metadata regeneration", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "nuclei-integration-test-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()

		cfgdir, err := os.MkdirTemp("", "nuclei-config-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(cfgdir)
		}()

		config.DefaultConfig.SetConfigDir(cfgdir)
		config.DefaultConfig.SetTemplatesDir(tmpDir)

		// Create multiple templates
		template1 := filepath.Join(tmpDir, "cves", "2023", "cve1.yaml")
		template2 := filepath.Join(tmpDir, "cves", "2023", "cve2.yaml")
		retired1 := filepath.Join(tmpDir, "cves", "2022", "old-cve.yaml")
		retired2 := filepath.Join(tmpDir, "exposures", "old-exposure.yaml")

		require.NoError(t, os.MkdirAll(filepath.Dir(template1), 0755))
		require.NoError(t, os.MkdirAll(filepath.Dir(retired1), 0755))
		require.NoError(t, os.MkdirAll(filepath.Dir(retired2), 0755))

		template1Content := `id: cve1
info:
  name: CVE1
  author: test
  severity: info`
		template2Content := `id: cve2
info:
  name: CVE2
  author: test
  severity: info`
		retired1Content := `id: old-cve
info:
  name: Old CVE
  author: test
  severity: info`
		retired2Content := `id: old-exposure
info:
  name: Old Exposure
  author: test
  severity: info`

		require.NoError(t, os.WriteFile(template1, []byte(template1Content), 0644))
		require.NoError(t, os.WriteFile(template2, []byte(template2Content), 0644))
		require.NoError(t, os.WriteFile(retired1, []byte(retired1Content), 0644))
		require.NoError(t, os.WriteFile(retired2, []byte(retired2Content), 0644))
		seedTemplateOwnership(t, tmpDir, template1, template2, retired1, retired2)

		// The current release retains template1 and template2.
		absTemplate1, _ := filepath.Abs(template1)
		absTemplate2, _ := filepath.Abs(template2)
		// Normalize paths consistently with ownership reconciliation.
		absTemplate1 = filepath.Clean(absTemplate1)
		absTemplate2 = filepath.Clean(absTemplate2)
		writtenTemplates := newWrittenTemplates(t, absTemplate1, absTemplate2)

		// Reconcile prior ownership with the current release.
		err = reconcileTemplateOwnership(tmpDir, writtenTemplates)
		require.NoError(t, err)
		require.NoFileExists(t, retired1, "retired template 1 should be deleted")
		require.NoFileExists(t, retired2, "retired template 2 should be deleted")

		// Regenerate metadata (simulating what updateTemplatesAt does)
		_, err = tm.regenerateTemplateMetadata(config.DefaultConfig)
		require.NoError(t, err)

		// Verify index only contains kept templates
		index, err := config.GetNucleiTemplatesIndex()
		require.NoError(t, err)
		require.Contains(t, index, "cve1", "index should contain kept template cve1")
		require.Contains(t, index, "cve2", "index should contain kept template cve2")
		require.NotContains(t, index, "old-cve", "index should not contain deleted template")
		require.NotContains(t, index, "old-exposure", "index should not contain deleted template")

		// Verify checksum only contains kept templates
		checksums, err := tm.getChecksumFromDir(tmpDir)
		require.NoError(t, err)
		require.Contains(t, checksums, template1, "checksum should contain kept template1")
		require.Contains(t, checksums, template2, "checksum should contain kept template2")
		require.NotContains(t, checksums, retired1, "checksum should not contain deleted template")
		require.NotContains(t, checksums, retired2, "checksum should not contain deleted template")

		// Verify empty directories are purged
		require.False(t, fileutil.FolderExists(filepath.Dir(retired1)), "empty directory should be purged")
		require.False(t, fileutil.FolderExists(filepath.Dir(retired2)), "empty directory should be purged")
	})

	t.Run("handles empty templates directory", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "nuclei-metadata-empty-test-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()

		cfgdir, err := os.MkdirTemp("", "nuclei-config-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(cfgdir)
		}()

		config.DefaultConfig.SetConfigDir(cfgdir)
		config.DefaultConfig.SetTemplatesDir(tmpDir)

		// Ensure templates directory exists (even if empty)
		require.NoError(t, os.MkdirAll(tmpDir, 0755))

		// Regenerate metadata on empty directory
		_, err = tm.regenerateTemplateMetadata(config.DefaultConfig)
		require.NoError(t, err, "should handle empty directory without error")

		// Index should exist but be empty or minimal
		indexPath := config.DefaultConfig.GetTemplateIndexFilePath()
		if fileutil.FileExists(indexPath) {
			index, err := config.GetNucleiTemplatesIndex()
			require.NoError(t, err)
			require.Empty(t, index, "index should be empty for empty templates directory")
		}
	})

	t.Run("purges empty directories", func(t *testing.T) {
		tmpDir, err := os.MkdirTemp("", "nuclei-metadata-purge-test-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(tmpDir)
		}()

		cfgdir, err := os.MkdirTemp("", "nuclei-config-*")
		require.NoError(t, err)
		defer func() {
			_ = os.RemoveAll(cfgdir)
		}()

		config.DefaultConfig.SetConfigDir(cfgdir)
		config.DefaultConfig.SetTemplatesDir(tmpDir)

		// Create empty nested directories
		emptyDir1 := filepath.Join(tmpDir, "empty1", "nested", "deep")
		emptyDir2 := filepath.Join(tmpDir, "empty2")
		require.NoError(t, os.MkdirAll(emptyDir1, 0755))
		require.NoError(t, os.MkdirAll(emptyDir2, 0755))

		// Create one template in a different directory
		templateFile := filepath.Join(tmpDir, "kept", "template.yaml")
		require.NoError(t, os.MkdirAll(filepath.Dir(templateFile), 0755))
		require.NoError(t, os.WriteFile(templateFile, []byte(`id: kept-template
info:
  name: Kept
  author: test
  severity: info`), 0644))

		// Regenerate metadata (should purge empty directories)
		_, err = tm.regenerateTemplateMetadata(config.DefaultConfig)
		require.NoError(t, err)

		// Verify empty directories were purged
		require.False(t, fileutil.FolderExists(emptyDir1), "empty nested directory should be purged")
		require.False(t, fileutil.FolderExists(emptyDir2), "empty directory should be purged")
		require.True(t, fileutil.FolderExists(filepath.Dir(templateFile)), "directory with template should not be purged")
	})
}

// A path holding a CRLF cannot survive a quoted CSV field, which turns the pair
// into a single newline, so the writer keeps such a path in the legacy format.
func TestChecksumFileRoundTripsAPathHoldingCRLF(t *testing.T) {
	if osutils.IsWindows() {
		t.Skip("CR and LF are not legal in Windows directory names")
	}
	root := filepath.Join(t.TempDir(), "templates\r\nbackup")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	templatePath := filepath.Join(root, "http", "indexed.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: indexed\n"), 0o644))

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	tm := &TemplateManager{}
	expected, err := tm.calculateChecksumMap(root)
	require.NoError(t, err)
	require.Contains(t, expected, templatePath)
	require.NoError(t, writeChecksumMap(config.DefaultConfig, expected))

	got, err := tm.getChecksumFromDir(root)
	require.NoError(t, err)
	require.Equal(t, expected, got, "the CRLF path comes back unchanged")
}

// A legacy file cut off before its final ';' still holds path,md5 records, and
// a path in one of them may hold a CRLF. Recovery has to keep that record
// rather than recompute the map and change the baseline the changelog compares
// against.
func TestGetChecksumFromDirRecoversATruncatedLegacyRecordHoldingCRLF(t *testing.T) {
	if osutils.IsWindows() {
		t.Skip("a Windows directory name cannot hold a CR or LF, so the fixture cannot be created")
	}
	root := filepath.Join(t.TempDir(), "templates\r\nbackup")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	firstPath := filepath.Join(root, "http", "first.yaml")
	secondPath := filepath.Join(root, "http", "second.yaml")
	require.NoError(t, os.WriteFile(firstPath, []byte("id: first\n"), 0o644))
	require.NoError(t, os.WriteFile(secondPath, []byte("id: second\n"), 0o644))

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	// The recorded hashes are not the hashes of the files on disk, so a
	// recovered map is distinguishable from a recomputed one. Both paths hold
	// a CRLF, and the file is cut off before its final ';'.
	firstRecorded := strings.Repeat("a", 32)
	secondRecorded := strings.Repeat("b", 32)
	legacy := firstPath + "," + firstRecorded + ";" + secondPath + "," + secondRecorded
	require.NoError(t, os.WriteFile(config.DefaultConfig.GetChecksumFilePath(), []byte(legacy), 0o600))

	tm := &TemplateManager{}
	got, err := tm.getChecksumFromDir(root)
	require.NoError(t, err)
	require.Equal(t, map[string]string{firstPath: firstRecorded, secondPath: secondRecorded}, got)
}

// A CSV file cut inside a path can still end with a ';' when the templates root
// holds one, which is not enough to call the content legacy. The cut record has
// no comma or a hash that runs into a newline, so the map is recomputed instead
// of recording a path fragment as a checksum.
func TestGetChecksumFromDirRecomputesACSVCutInsideAPath(t *testing.T) {
	root := filepath.Join(t.TempDir(), "templates; backup")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	firstPath := filepath.Join(root, "http", "first.yaml")
	secondPath := filepath.Join(root, "http", "second.yaml")
	require.NoError(t, os.WriteFile(firstPath, []byte("id: first\n"), 0o644))
	require.NoError(t, os.WriteFile(secondPath, []byte("id: second\n"), 0o644))

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	tm := &TemplateManager{}
	expected, err := tm.calculateChecksumMap(root)
	require.NoError(t, err)
	require.NoError(t, writeChecksumMap(config.DefaultConfig, expected))
	raw, err := os.ReadFile(config.DefaultConfig.GetChecksumFilePath())
	require.NoError(t, err)

	// Cut the file right after the ';' that sits inside the second record's path.
	text := string(raw)
	sep := string(filepath.Separator)
	cut := strings.Index(text, "; backup"+sep+"http"+sep+"second.yaml")
	require.Greater(t, cut, -1)
	require.NoError(t, os.WriteFile(config.DefaultConfig.GetChecksumFilePath(), []byte(text[:cut+1]), 0o600))

	got, err := tm.getChecksumFromDir(root)
	require.NoError(t, err)
	require.Equal(t, expected[firstPath], got[firstPath], "the file cut inside a path is recomputed")
	require.Equal(t, expected[secondPath], got[secondPath])
	for path := range got {
		if filepath.Base(path) == ".checksum" {
			continue
		}
		require.Contains(t, path, string(filepath.Separator)+"http"+string(filepath.Separator), "no path fragment may be recorded as a checksum")
	}
}

// A quoted CSV file cut after a ';' that sits inside a path still ends with that
// semicolon, which alone would call the content legacy. The quote says it was
// CSV, so the map is recomputed instead of reading the path fragment as a
// checksum.
func TestGetChecksumFromDirRecomputesAQuotedCSVCutAfterAPathSemicolon(t *testing.T) {
	root := filepath.Join(t.TempDir(), "templates,foo; backup")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "http"), 0o755))
	firstPath := filepath.Join(root, "http", "a.yaml")
	secondPath := filepath.Join(root, "http", "b.yaml")
	require.NoError(t, os.WriteFile(firstPath, []byte("id: a\n"), 0o644))
	require.NoError(t, os.WriteFile(secondPath, []byte("id: b\n"), 0o644))

	oldConfigDir := config.DefaultConfig.GetConfigDir()
	oldTemplatesDir := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.SetConfigDir(t.TempDir())
	config.DefaultConfig.SetTemplatesDir(root)
	t.Cleanup(func() {
		config.DefaultConfig.SetConfigDir(oldConfigDir)
		config.DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	tm := &TemplateManager{}
	expected, err := tm.calculateChecksumMap(root)
	require.NoError(t, err)
	require.NoError(t, writeChecksumMap(config.DefaultConfig, expected))
	raw, err := os.ReadFile(config.DefaultConfig.GetChecksumFilePath())
	require.NoError(t, err)

	text := string(raw)
	cut := strings.Index(text, "; ")
	require.Greater(t, cut, -1)
	require.Contains(t, text[:cut+1], `"`, "the writer quotes a path holding a comma")
	require.NoError(t, os.WriteFile(config.DefaultConfig.GetChecksumFilePath(), []byte(text[:cut+1]), 0o600))

	got, err := tm.getChecksumFromDir(root)
	require.NoError(t, err)
	require.Equal(t, expected[firstPath], got[firstPath], "a quoted file cut inside a path is recomputed")
	require.Equal(t, expected[secondPath], got[secondPath])
	for path := range got {
		if filepath.Base(path) == ".checksum" {
			continue
		}
		require.Contains(t, path, string(filepath.Separator)+"http"+string(filepath.Separator), "no path fragment may be recorded as a checksum")
	}
}

// TestUpdateIfOutdatedConcurrentWithVersionCheck is a regression test for a data
// race between the version check recording the latest templates version
// (WriteVersionCheckData) and the update decision reading it. Run with -race.
func TestUpdateIfOutdatedConcurrentWithVersionCheck(t *testing.T) {
	cfg := &config.Config{
		TemplateVersion:              "v10.2.0",
		LatestNucleiTemplatesVersion: "v10.1.0",
		Logger:                       gologger.DefaultLogger,
	}
	cfg.SetStateDir(t.TempDir())
	cfg.SetTemplatesDir(t.TempDir())
	require.NoError(t, cfg.WriteTemplatesConfig())
	previousConfig := config.DefaultConfig
	config.DefaultConfig = cfg
	t.Cleanup(func() { config.DefaultConfig = previousConfig })

	var fetches atomic.Int64
	tm := &TemplateManager{fetchLatestRelease: func() (templateRelease, error) {
		fetches.Add(1)
		return fakeTemplateRelease{version: "v10.2.0"}, nil
	}}

	// With no latest version recorded yet, the update check falls back to the
	// GitHub release.
	cfg.LatestNucleiTemplatesVersion = ""
	require.NoError(t, tm.updateIfOutdatedLocked())
	require.Equal(t, int64(1), fetches.Load())
	cfg.LatestNucleiTemplatesVersion = "v10.1.0"

	stop := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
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

	wg.Add(8)
	for i := 0; i < 8; i++ {
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if err := tm.updateIfOutdatedLocked(); err != nil {
						t.Errorf("update if outdated: %v", err)
						return
					}
					if version := cfg.GetTemplateVersion(); version != "v10.2.0" {
						t.Errorf("template version = %q, want v10.2.0", version)
						return
					}
				}
			}
		}()
	}

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()

	require.Positive(t, fetches.Load(), "the fallback to the GitHub release was not exercised")
	require.Equal(t, "v10.2.0", cfg.GetTemplateVersion())
	require.Contains(t, []string{"v10.1.0", "v10.1.1"}, cfg.GetLatestNucleiTemplatesVersion())
}

// TestUpdateIfOutdatedConcurrentWithTemplateVersionChange is a regression test
// for the fallback update decision reading the installed templates version
// while another process records a new one. Run with -race.
func TestUpdateIfOutdatedConcurrentWithTemplateVersionChange(t *testing.T) {
	cfg := &config.Config{TemplateVersion: "v10.2.0", Logger: gologger.DefaultLogger}
	cfg.SetStateDir(t.TempDir())
	cfg.SetTemplatesDir(t.TempDir())
	require.NoError(t, cfg.WriteTemplatesConfig())
	previousConfig := config.DefaultConfig
	config.DefaultConfig = cfg
	t.Cleanup(func() { config.DefaultConfig = previousConfig })

	tm := &TemplateManager{fetchLatestRelease: func() (templateRelease, error) {
		return fakeTemplateRelease{version: "v10.2.0"}, nil
	}}

	stop := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				version := "v10.2.0"
				if i%2 == 1 {
					version = "v10.2.1"
				}
				if err := cfg.SetTemplatesVersion(version); err != nil {
					t.Errorf("set templates version: %v", err)
					return
				}
			}
		}
	}()

	wg.Add(8)
	for i := 0; i < 8; i++ {
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if err := tm.updateIfOutdatedLocked(); err != nil {
						t.Errorf("update if outdated: %v", err)
						return
					}
				}
			}
		}()
	}

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()

	require.Contains(t, []string{"v10.2.0", "v10.2.1"}, cfg.GetTemplateVersion())
}
