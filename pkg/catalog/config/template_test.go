package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	osutils "github.com/projectdiscovery/utils/os"
	"github.com/stretchr/testify/require"
)

// toAbs converts a slash separated absolute path into an OS specific absolute
// path, prefixing it with the system volume on Windows.
func toAbs(p string) string {
	if osutils.IsWindows() {
		// Infer the drive letter from the Windows system path
		// SystemRoot or WINDIR typically points to something like "C:\Windows"
		systemRoot := os.Getenv("SystemRoot")
		if systemRoot == "" {
			systemRoot = os.Getenv("WINDIR")
		}
		// Extract volume name (e.g., "C:") from the system path
		volumeName := filepath.VolumeName(systemRoot)
		if volumeName == "" {
			// Fallback to C: if we can't determine the volume
			volumeName = "C:"
		}
		return filepath.FromSlash(volumeName + p)
	}
	return filepath.FromSlash(p)
}

// TestIsTemplate checks template detection for supported extensions, excluded
// directories and known config files.
func TestIsTemplate(t *testing.T) {
	tests := []struct {
		name    string
		fpath   string
		rootDir string
		want    bool
	}{
		{
			name:    "valid template",
			fpath:   "dns/cname.yaml",
			rootDir: "",
			want:    true,
		},
		{
			name:    "excluded directory relative",
			fpath:   "helpers/data.txt",
			rootDir: "",
			want:    false,
		},
		{
			name:    "excluded directory .git",
			fpath:   ".git/config",
			rootDir: "",
			want:    false,
		},
		{
			name:    "absolute path with excluded parent dir (bug fix)",
			fpath:   toAbs("/path/to/somewhere/that/has/helpers/dir/nuclei/nuclei-templates/dns/cname.yaml"),
			rootDir: toAbs("/path/to/somewhere/that/has/helpers/dir/nuclei/nuclei-templates"),
			want:    true,
		},
		{
			name:    "absolute path with excluded dir inside root",
			fpath:   toAbs("/path/to/somewhere/that/has/helpers/dir/nuclei/nuclei-templates/helpers/data.txt"),
			rootDir: toAbs("/path/to/somewhere/that/has/helpers/dir/nuclei/nuclei-templates"),
			want:    false,
		},
		{
			name:    "absolute path without root (skip check)",
			fpath:   toAbs("/opt/helpers/foo.yaml"),
			rootDir: "",
			want:    true,
		},
		{
			name:    "valid template with different extension",
			fpath:   "dns/cname.json",
			rootDir: "",
			want:    true,
		},
		{
			name:    "invalid extension",
			fpath:   "dns/cname.txt",
			rootDir: "",
			want:    false,
		},
		{
			name:    "excluded config file",
			fpath:   "cves.json",
			rootDir: "",
			want:    false,
		},
		{
			name:    "excluded config file in subdirectory",
			fpath:   "nuclei-templates/TEMPLATES-STATS.json",
			rootDir: "",
			want:    false,
		},
		{
			name:    "template name containing config file name",
			fpath:   "http/cves.json.yaml",
			rootDir: "",
			want:    true,
		},
		{
			name:    "json template name containing config file name",
			fpath:   "http/contributors.json.json",
			rootDir: "",
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsTemplateWithRoot(tt.fpath, tt.rootDir)
			require.Equal(t, tt.want, got, "IsTemplateWithRoot(%q, %q)", tt.fpath, tt.rootDir)
		})
	}
}

// TestIsKnownConfigFile ensures only exact config file base names match, and
// names that merely contain one (e.g. cves.json.yaml) do not.
func TestIsKnownConfigFile(t *testing.T) {
	for _, fpath := range []string{
		"cves.json",
		"contributors.json",
		"TEMPLATES-STATS.json",
		toAbs("/home/user/nuclei-templates/cves.json"),
		"https://example.com/nuclei-templates/cves.json",
	} {
		require.True(t, IsKnownConfigFile(fpath), "IsKnownConfigFile(%q)", fpath)
	}

	for _, fpath := range []string{
		"cves.json.yaml",
		"http/cves.json.yaml",
		"my-contributors.json",
		toAbs("/home/user/cves.json/test.yaml"),
	} {
		require.False(t, IsKnownConfigFile(fpath), "IsKnownConfigFile(%q)", fpath)
	}
}

func TestGetNucleiTemplatesIndexIncludesCustomDirSiblingPrefix(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	customGitHubDir := filepath.Join(tmpDir, "github")
	require.NoError(t, os.MkdirAll(customGitHubDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(customGitHubDir, "custom-template.yaml"), []byte(`id: custom-template
info:
  name: Custom Template
  author: test
  severity: info`), 0644))

	siblingDir := filepath.Join(tmpDir, "github-evil")
	require.NoError(t, os.MkdirAll(siblingDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(siblingDir, "sibling-template.yaml"), []byte(`id: sibling-template
info:
  name: Sibling Template
  author: test
  severity: info`), 0644))

	index, err := GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.NotContains(t, index, "custom-template", "custom template directory should be excluded")
	require.Contains(t, index, "sibling-template", "custom directory sibling prefix should be indexed")
}

// TestURLClassificationAndFormatAgree keeps the two URL rules in step: a URL
// the catalog accepts as a template must also have a format the parser can
// decode, because the parser picks its decoder from the same extension. A URL
// that names the file only in its query is the case that drifted: the
// classification rule read the URL suffix while the format rule read the path.
func TestURLClassificationAndFormatAgree(t *testing.T) {
	urls := []string{
		"https://example.com/t.yaml",
		"https://example.com/t.json?raw=1",
		"https://example.com/t.YAML",
		"https://example.com/download?file=t.yaml",
		"https://example.com/download?file=t.json&v=2",
		"https://example.com/download?file=t.txt",
		"https://example.com/download",
	}
	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			accepted := IsTemplateURL(u)
			format := GetTemplateFormatFromExt(u)
			if accepted != (format != Unknown) {
				t.Fatalf("%s: IsTemplateURL=%v but GetTemplateFormatFromExt=%v", u, accepted, format)
			}
		})
	}
}

// TestWriteTemplatesIndexRoundTripsPaths pins the index writer to the format
// its reader uses: GetNucleiTemplatesIndex parses .templates-index with
// encoding/csv. Concatenating id and path by hand writes a record a csv reader
// cannot read back whenever the path holds a comma or a quote, which are both
// legal in a directory name.
func TestWriteTemplatesIndexRoundTripsPaths(t *testing.T) {
	tests := []struct {
		name          string
		dirName       string
		skipOnWindows bool
	}{
		{name: "comma in templates root", dirName: "templates, backup"},
		// A double quote is not a legal character in a Windows file name, so the
		// case cannot be constructed there at all. The comma above is legal on
		// every platform and carries the same escaping requirement.
		{name: "quote in templates root", dirName: `templates "backup"`, skipOnWindows: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.skipOnWindows && osutils.IsWindows() {
				t.Skip("a double quote is not a legal character in a Windows file name")
			}

			root := filepath.Join(t.TempDir(), test.dirName)
			if err := os.MkdirAll(filepath.Join(root, "http"), 0o755); err != nil {
				t.Fatalf("create templates root: %v", err)
			}

			index := map[string]string{
				"indexed-template": filepath.Join(root, "http", "indexed.yaml"),
				"other-template":   filepath.Join(root, "http", "other.yaml"),
			}
			// The reader keeps only the entries whose file exists, so the
			// templates the index names have to be there.
			for id, path := range index {
				if err := os.WriteFile(path, []byte("id: "+id+"\n"), 0o600); err != nil {
					t.Fatalf("write template %s: %v", path, err)
				}
			}

			cfg := &Config{}
			cfg.SetTemplatesDir(root)
			if err := cfg.WriteTemplatesIndex(index); err != nil {
				t.Fatalf("write templates index: %v", err)
			}

			// Read it back through the reader the writer is paired with, so a
			// change to either side's settings shows up here instead of in the
			// index a scan builds from.
			got, err := readTemplatesIndexFile(cfg.GetTemplateIndexFilePath())
			if err != nil {
				t.Fatalf("read templates index: %v", err)
			}
			require.Equal(t, index, got)
		})
	}
}

// TestGetNucleiTemplatesIndexRebuildsMalformedIndex covers the read side of the
// same file. A record that carries a third field is not the shape this package
// writes, and a file whose records are uniformly malformed still parses, so
// every entry would be dropped in silence: field two is a truncated path that
// does not exist. The index is derived data, so it is rebuilt from the
// templates on disk instead.
func TestGetNucleiTemplatesIndexRebuildsMalformedIndex(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	templatePath := filepath.Join(tmpDir, "http", "indexed.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(templatePath), 0o755))
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: indexed-template
info:
  name: Indexed Template
  author: test
  severity: info`), 0644))

	// What WriteTemplatesIndex produced for a root named "templates, backup".
	malformed := "indexed-template," + filepath.Join(tmpDir, "templates") + ", backup/http/indexed.yaml\n"
	require.NoError(t, os.WriteFile(DefaultConfig.GetTemplateIndexFilePath(), []byte(malformed), 0o600))

	index, err := GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"indexed-template": templatePath}, index)

	rebuilt, err := readTemplatesIndexFile(DefaultConfig.GetTemplateIndexFilePath())
	require.NoError(t, err)
	require.Equal(t, index, rebuilt)
}

func TestGetNucleiTemplatesIndexRebuildsEmptyIndex(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	templatePath := filepath.Join(tmpDir, "http", "indexed.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(templatePath), 0o755))
	require.NoError(t, os.WriteFile(templatePath, []byte("id: indexed-template\n"), 0o644))
	require.NoError(t, os.WriteFile(DefaultConfig.GetTemplateIndexFilePath(), nil, 0o600))

	index, err := GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"indexed-template": templatePath}, index)

	rebuilt, err := readTemplatesIndexFile(DefaultConfig.GetTemplateIndexFilePath())
	require.NoError(t, err)
	require.Equal(t, index, rebuilt)
}

func TestGetNucleiTemplatesIndexDoesNotPersistPartialRebuild(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	validPath := filepath.Join(tmpDir, "http", "valid.yaml")
	brokenPath := filepath.Join(tmpDir, "http", "broken.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(validPath), 0o755))
	require.NoError(t, os.WriteFile(validPath, []byte("id: valid-template\n"), 0o644))
	require.NoError(t, os.WriteFile(brokenPath, []byte("id: [unterminated\n"), 0o644))

	malformed := "indexed-template," + filepath.Join(tmpDir, "templates") + ", backup/http/indexed.yaml\n"
	require.NoError(t, os.WriteFile(DefaultConfig.GetTemplateIndexFilePath(), []byte(malformed), 0o600))

	index, err := GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"valid-template": validPath}, index)

	// The walk skipped the broken template, so the malformed index must stay in
	// place for the next call to rebuild once the template is readable again.
	require.NoError(t, os.WriteFile(brokenPath, []byte("id: repaired-template\n"), 0o644))
	index, err = GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"valid-template": validPath, "repaired-template": brokenPath}, index)

	rebuilt, err := readTemplatesIndexFile(DefaultConfig.GetTemplateIndexFilePath())
	require.NoError(t, err)
	require.Equal(t, index, rebuilt)
}

func TestGetNucleiTemplatesIndexDoesNotPersistRebuildWhenStatFails(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	validPath := filepath.Join(tmpDir, "http", "valid.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(validPath), 0o755))
	require.NoError(t, os.WriteFile(validPath, []byte("id: valid-template\n"), 0o644))

	linkedPath := filepath.Join(tmpDir, "http", "linked.yaml")
	targetPath := filepath.Join(t.TempDir(), "target.yaml")
	if err := os.Symlink(targetPath, linkedPath); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	malformed := "indexed-template," + filepath.Join(tmpDir, "templates") + ", backup/http/indexed.yaml\n"
	require.NoError(t, os.WriteFile(DefaultConfig.GetTemplateIndexFilePath(), []byte(malformed), 0o600))

	index, err := GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"valid-template": validPath}, index)

	require.NoError(t, os.WriteFile(targetPath, []byte("id: linked-template\n"), 0o644))
	index, err = GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"valid-template": validPath, "linked-template": linkedPath}, index)
}

func TestGetNucleiTemplatesIndexSkipsNonRegularEntriesWhileRebuilding(t *testing.T) {
	if osutils.IsWindows() {
		t.Skip("named pipes are not available on Windows")
	}

	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	// A named pipe with a template's extension. Reading it blocks until a writer
	// opens it, and the walk holds the config lock, so the walk must not open
	// it: the rebuild finishes and the pipe is not part of the index.
	fifoPath := filepath.Join(tmpDir, "http", "blocked.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(fifoPath), 0o755))
	require.NoError(t, mkFifo(fifoPath))
	validPath := filepath.Join(tmpDir, "http", "valid.yaml")
	require.NoError(t, os.WriteFile(validPath, []byte("id: valid-template\n"), 0o644))

	malformed := "indexed-template," + filepath.Join(tmpDir, "templates") + ", backup/http/indexed.yaml\n"
	require.NoError(t, os.WriteFile(DefaultConfig.GetTemplateIndexFilePath(), []byte(malformed), 0o600))

	done := make(chan map[string]string, 1)
	failures := make(chan error, 1)
	go func() {
		index, err := GetNucleiTemplatesIndex()
		if err != nil {
			failures <- err
			return
		}
		done <- index
	}()

	select {
	case err := <-failures:
		t.Fatalf("GetNucleiTemplatesIndex failed: %v", err)
	case index := <-done:
		require.Equal(t, map[string]string{"valid-template": validPath}, index)
	case <-time.After(5 * time.Second):
		t.Fatal("the rebuild blocked on the named pipe instead of skipping it")
	}

	rebuilt, err := readTemplatesIndexFile(DefaultConfig.GetTemplateIndexFilePath())
	require.NoError(t, err)
	require.Equal(t, map[string]string{"valid-template": validPath}, rebuilt)
}

func TestTemplatesIndexReadAndWriteUseConfigLock(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	DefaultConfig.m.Lock()
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_ = DefaultConfig.WriteTemplatesIndex(map[string]string{"id": filepath.Join(tmpDir, "x.yaml")})
	}()
	select {
	case <-writeDone:
		DefaultConfig.m.Unlock()
		t.Fatal("WriteTemplatesIndex did not wait for the config lock")
	case <-time.After(100 * time.Millisecond):
	}
	DefaultConfig.m.Unlock()
	select {
	case <-writeDone:
	case <-time.After(time.Second):
		t.Fatal("WriteTemplatesIndex did not finish after the lock was released")
	}

	DefaultConfig.m.Lock()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		_, _ = GetNucleiTemplatesIndex()
	}()
	select {
	case <-readDone:
		DefaultConfig.m.Unlock()
		t.Fatal("GetNucleiTemplatesIndex did not wait for the config lock")
	case <-time.After(100 * time.Millisecond):
	}
	DefaultConfig.m.Unlock()
	select {
	case <-readDone:
	case <-time.After(time.Second):
		t.Fatal("GetNucleiTemplatesIndex did not finish after the lock was released")
	}
}

// A record naming a path the disk does not have means the cache no longer
// describes the templates, so the caller rebuilds instead of being handed the
// records that happen to still resolve.
func TestGetNucleiTemplatesIndexRebuildsWhenARecordNamesAMissingPath(t *testing.T) {
	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	validPath := filepath.Join(tmpDir, "http", "valid.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(validPath), 0o755))
	require.NoError(t, os.WriteFile(validPath, []byte("id: valid-template\n"), 0o644))

	stale := "gone-template," + filepath.Join(tmpDir, "http", "gone.yaml") + "\n"
	require.NoError(t, os.WriteFile(DefaultConfig.GetTemplateIndexFilePath(), []byte(stale), 0o600))

	index, err := GetNucleiTemplatesIndex()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"valid-template": validPath}, index)

	rebuilt, err := readTemplatesIndexFile(DefaultConfig.GetTemplateIndexFilePath())
	require.NoError(t, err)
	require.Equal(t, index, rebuilt, "the rebuilt index replaces the stale record")
}

// A path holding a CRLF cannot round-trip through a quoted CSV field, which
// turns the pair into a single newline, so the next read rebuilds it. The
// write itself must still succeed, because template install and update fail
// when the index cannot be written.
func TestWriteTemplatesIndexWritesAPathHoldingCRLF(t *testing.T) {
	if osutils.IsWindows() {
		t.Skip("CR and LF are not legal in Windows directory names")
	}

	tmpDir := t.TempDir()
	cfgDir := t.TempDir()

	oldConfigDir := DefaultConfig.GetConfigDir()
	oldTemplatesDir := DefaultConfig.TemplatesDirectory
	DefaultConfig.SetConfigDir(cfgDir)
	DefaultConfig.SetTemplatesDir(tmpDir)
	t.Cleanup(func() {
		DefaultConfig.SetConfigDir(oldConfigDir)
		DefaultConfig.SetTemplatesDir(oldTemplatesDir)
	})

	path := filepath.Join(tmpDir, "templates\r\nbackup", "a.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("id: crlf-template\n"), 0o644))

	require.NoError(t, DefaultConfig.WriteTemplatesIndex(map[string]string{"crlf-template": path}))

	// The lookup still answers correctly: the record does not survive the
	// round trip, so the read rebuilds from the templates on disk.
	index, readErr := GetNucleiTemplatesIndex()
	require.NoError(t, readErr)
	require.Equal(t, map[string]string{"crlf-template": path}, index)
}
