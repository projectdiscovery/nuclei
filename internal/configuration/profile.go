package configuration

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	catalogconfig "github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/extensions"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	fileutil "github.com/projectdiscovery/utils/file"
)

// TemplatesDirectory returns the final template directory used while loading
// configuration and resolving profiles.
func TemplatesDirectory(options *types.Options, config *catalogconfig.Config) string {
	if templatesDir, overridden := TemplatesDirectoryOverride(options); overridden {
		return templatesDir
	}

	return config.GetTemplateDir()
}

// TemplatesDirectoryOverride returns an explicit flag/config or environment
// template directory.
func TemplatesDirectoryOverride(options *types.Options) (string, bool) {
	templatesDir := options.NewTemplatesDirectory
	if templatesDir == "" {
		templatesDir = os.Getenv(catalogconfig.NucleiTemplatesDirEnv)
	}

	if templatesDir == "" {
		return "", false
	}

	if absPath, err := filepath.Abs(templatesDir); err == nil {
		return absPath, true
	}

	return templatesDir, true
}

// ResolveProfilePath resolves a profile path or profile ID against the active
// template root.
//
// The value is read in a fixed order, and each step handles only the form it
// owns:
//
//  1. an ID, a bare name with no directory part and no extension, is looked up
//     by file name anywhere under <templates>/profiles, and never as a path;
//  2. an absolute path is used as written;
//  3. a relative path is taken from the working directory when the file is
//     there, including one that starts with the profiles directory;
//  4. a path that starts with the profiles directory is relative to the
//     templates root, at any depth: profiles/x.yaml and
//     profiles/nested/x.yaml both name a file inside <templates>/profiles;
//  5. any other relative path is taken from <templates>/profiles.
//
// A value that matches no ID and no file reports which form was tried.
func ResolveProfilePath(profilePath, templatesDir string) (string, error) {
	if profilePath == "" {
		return "", fmt.Errorf("profile is empty")
	}

	profilesDir := filepath.Join(templatesDir, "profiles")

	if isProfileID(profilePath) {
		path, err := findProfilePathByID(profilePath, profilesDir)
		if err != nil {
			return "", err
		}

		// A bare name is an ID and never a path, so an ID that matches no
		// profile does not fall through to the working directory: a target line
		// reads "Makefile" as a profile ID, not as ./Makefile. FileExists
		// follows a symlink, so a link to a regular file still resolves and a
		// link to a directory does not.
		if path == "" || !fileutil.FileExists(path) {
			return "", fmt.Errorf("%q is not a profile ID or profile path", profilePath)
		}

		return path, nil
	}

	resolved := resolveProfileFilePath(profilePath, templatesDir, profilesDir)
	if !fileutil.FileExists(resolved) {
		return "", fmt.Errorf("given template profile file %q does not exist", resolved)
	}

	return resolved, nil
}

// isProfileID reports whether value names a profile by ID. An ID is a bare file
// name without an extension, so a value with a directory part is a path and a
// value with an extension is a file name.
func isProfileID(value string) bool {
	return value != "" &&
		filepath.Ext(value) == "" &&
		!strings.ContainsRune(value, '/') &&
		!strings.ContainsRune(value, os.PathSeparator)
}

// resolveProfileFilePath maps a profile value that is not an ID onto a file
// path. It does not check that the file exists, so the caller can report which
// form was tried.
func resolveProfileFilePath(profilePath, templatesDir, profilesDir string) string {
	if filepath.IsAbs(profilePath) {
		return profilePath
	}

	cleanPath := filepath.Clean(profilePath)

	// The working directory comes first, so a run from a directory with its own
	// profiles/ folder reads that copy and not the one in the templates root.
	if currentDir, err := os.Getwd(); err == nil {
		if candidate := filepath.Join(currentDir, cleanPath); fileutil.FileExists(candidate) {
			return candidate
		}
	}

	// A path that starts with the profiles directory is relative to the
	// templates root at any depth. Comparing the first element rather than the
	// whole parent directory is what keeps profiles/nested/x.yaml from
	// resolving to <templates>/profiles/profiles/nested/x.yaml.
	if first, _, _ := strings.Cut(filepath.ToSlash(cleanPath), "/"); first == filepath.Base(profilesDir) {
		return filepath.Join(templatesDir, cleanPath)
	}

	return filepath.Join(profilesDir, cleanPath)
}

// findProfilePathByID returns the profile file whose name without its extension
// is profileID, or an empty string when no profile matches. A missing profiles
// directory is no match, so the caller reports the ID as unknown instead of a
// failed walk.
func findProfilePathByID(profileID, profilesDir string) (string, error) {
	if !fileutil.FolderExists(profilesDir) {
		return "", nil
	}

	// Profiles can share a name in different directories, so the shallowest
	// match wins: an ID keeps resolving to the same file when a profile is
	// added deeper in the tree, and the walk order breaks a tie between equal
	// depths.
	var profilePath string

	bestDepth := -1

	walkRoot := profilesDir
	if info, err := os.Lstat(profilesDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if resolved, err := filepath.EvalSymlinks(profilesDir); err == nil {
			walkRoot = resolved
		}
	}

	err := filepath.WalkDir(walkRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			// A directory that cannot be read holds no match, but it does not
			// invalidate the ones the walk can still reach: skip it and keep
			// looking, so a shallower profile behind it still wins and a match
			// already found is still returned.
			if path != walkRoot && entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return err
		}

		if entry.IsDir() {
			if bestDepth != -1 {
				relative, err := filepath.Rel(walkRoot, path)
				if err != nil {
					return err
				}
				// Even a file directly inside this directory would be as
				// deep as the match we already found, or deeper.
				if relative != "." && strings.Count(filepath.ToSlash(relative), "/")+1 >= bestDepth {
					return fs.SkipDir
				}
			}
			return nil
		}

		ext := filepath.Ext(path)
		if ext != extensions.YAML && ext != extensions.YML {
			return nil
		}

		if strings.TrimSuffix(filepath.Base(path), ext) != profileID {
			return nil
		}

		// A matching entry that does not resolve to a file is skipped so a
		// dangling or directory symlink cannot shadow a deeper profile.
		if !fileutil.FileExists(path) {
			return nil
		}

		relative, err := filepath.Rel(walkRoot, path)
		if err != nil {
			return err
		}

		depth := strings.Count(filepath.ToSlash(relative), "/")
		if bestDepth == -1 || depth < bestDepth {
			profilePath = filepath.Join(profilesDir, relative)
			bestDepth = depth
		}
		// Nothing is shallower than a file directly in the profiles directory.
		if depth == 0 {
			return fs.SkipAll
		}

		return nil
	})

	if err != nil {
		return "", fmt.Errorf("search profile ID %q in %q: %w", profileID, profilesDir, err)
	}

	return profilePath, nil
}

// ApplyProfile processes profile-only inline targets and secrets after its
// flag values have been merged. It returns the private directory that owns a
// generated inline-secrets file.
func ApplyProfile(profilePath string, options *types.Options) (string, error) {
	if profilePath == "" {
		return "", nil
	}

	options.Targets = appendInlineTargets(options.Targets, options.InlineTargetsList)
	if strings.Contains(options.TargetsFilePath, "\n") {
		options.Targets = appendInlineTargets(options.Targets, options.TargetsFilePath)
		options.TargetsFilePath = ""
	}

	return processInlineSecretsFromProfile(profilePath, options)
}

func appendInlineTargets(targets []string, input string) []string {
	for target := range strings.SplitSeq(strings.TrimSpace(input), "\n") {
		target = strings.TrimSpace(target)
		if target != "" && !strings.HasPrefix(target, "#") {
			targets = append(targets, target)
		}
	}

	return targets
}

type profileSecrets struct {
	Secrets any `yaml:"secrets"`
}

func processInlineSecretsFromProfile(profilePath string, options *types.Options) (string, error) {
	data, err := os.ReadFile(profilePath)
	if err != nil {
		return "", fmt.Errorf("read profile file %q: %w", profilePath, err)
	}

	var profile profileSecrets
	if err := yaml.Unmarshal(data, &profile); err != nil {
		return "", fmt.Errorf("parse profile YAML %q: %w", profilePath, err)
	}

	if profile.Secrets == nil {
		return "", nil
	}

	secretsData, err := yaml.Marshal(profile.Secrets)
	if err != nil {
		return "", fmt.Errorf("marshal inline profile secrets: %w", err)
	}

	tempDir, err := os.MkdirTemp("", "nuclei-secrets-*")
	if err != nil {
		return "", fmt.Errorf("create inline secrets directory: %w", err)
	}

	removeDir := true
	defer func() {
		if removeDir {
			_ = os.RemoveAll(tempDir)
		}
	}()

	tempPath := filepath.Join(tempDir, "inline-secrets.yaml")
	if err := os.WriteFile(tempPath, secretsData, 0o600); err != nil {
		return "", fmt.Errorf("write inline secrets file %q: %w", tempPath, err)
	}

	removeDir = false
	options.SecretsFile = append(options.SecretsFile, tempPath)

	return tempDir, nil
}
