package config

import (
	"os"
	"path/filepath"
	"testing"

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
