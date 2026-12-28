package disk

import (
	stderrors "errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/logrusorgru/aurora/v4"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	updateutils "github.com/projectdiscovery/utils/update"
	urlutil "github.com/projectdiscovery/utils/url"
)

var deprecatedPathsCounter int

// evalSymlinks resolves symlinks for pathIdentity. It is a variable so tests
// can count how many times the file system is consulted.
var evalSymlinks = filepath.EvalSymlinks

// GetTemplatesPath returns a list of absolute paths for the provided template list.
func (c *DiskCatalog) GetTemplatesPath(definitions []string) ([]string, map[string]error) {
	// keeps track of processed dirs and files
	processed := make(map[string]bool)
	allTemplates := []string{}
	erred := make(map[string]error)
	// A scan returns thousands of templates spread over few directories, so
	// each directory is resolved once per call instead of once per template.
	canonicalDirs := make(map[string]string)

	for _, t := range definitions {
		if config.IsKnownConfigFile(t) {
			continue
		}
		if strings.Contains(t, urlutil.SchemeSeparator) && config.IsRemoteTemplateURL(t) {
			if _, ok := processed[t]; !ok {
				processed[t] = true
				allTemplates = append(allTemplates, t)
			}
		} else {
			paths, err := c.GetTemplatePath(t)
			if err != nil {
				erred[t] = err
			}
			for _, path := range paths {
				key := c.pathIdentity(path, canonicalDirs)
				if _, ok := processed[key]; !ok {
					processed[key] = true
					allTemplates = append(allTemplates, path)
				}
			}
		}
	}
	// purge all false positives
	filteredTemplates := []string{}
	for _, v := range allTemplates {
		if !config.IsKnownConfigFile(v) {
			filteredTemplates = append(filteredTemplates, v)
		}
	}

	return filteredTemplates, erred
}

// GetTemplatePath parses the specified input template path and returns a compiled
// list of finished absolute paths to the templates evaluating any glob patterns
// or folders provided as in.
func (c *DiskCatalog) GetTemplatePath(target string) ([]string, error) {
	processed := make(map[string]struct{})

	if c.templatesFS == nil {
		var err error
		target, err = c.convertPathToAbsolute(target)
		if err != nil {
			return nil, errors.Wrapf(err, "could not find template file")
		}
	}

	if strings.Contains(target, "*") {
		globMatches, globErr := c.findGlobPathMatches(target, processed)
		if globErr != nil {
			if len(globMatches) == 0 {
				return nil, errors.Wrap(globErr, "could not globbing path")
			}
			// Part of the glob matched, so the caller gets those templates and
			// the error for the part that could not be read.
			return globMatches, errors.Wrap(globErr, "could not read every glob match")
		}

		if len(globMatches) > 0 {
			return globMatches, nil
		}
		return globMatches, fmt.Errorf("%w in path %q", ErrNoTemplatesFound, target)
	}

	// `target` is either a file or a directory
	match, file, err := c.findFileMatches(target, processed)
	if err != nil {
		return nil, errors.Wrap(err, "could not find file")
	}

	if file {
		if match != "" {
			return []string{match}, nil
		}
		return nil, nil
	}

	// Recursively walk down the Templates directory and run all
	// the template file checks
	matches, walkErr := c.findDirectoryMatches(target, processed, target)
	if walkErr != nil {
		if len(matches) == 0 {
			return nil, errors.Wrap(walkErr, "could not find directory matches")
		}
		// The templates that were read are still usable, and the caller is
		// told which part of the tree it could not read.
		return matches, errors.Wrap(walkErr, "could not read every template in this directory")
	}

	if len(matches) == 0 {
		return nil, fmt.Errorf("%w in path %q", ErrNoTemplatesFound, target)
	}

	return matches, nil
}

// convertPathToAbsolute resolves the paths provided to absolute paths
// before doing any operations on them regardless of them being BLOB, folders, files, etc.
func (c *DiskCatalog) convertPathToAbsolute(t string) (string, error) {
	if strings.Contains(t, "*") {
		// Only the part before the first wildcard can exist on disk, so that
		// is the part to resolve. Resolving the whole parent directory would
		// fail for a wildcard in a directory name, like http/*/exposures/*.yaml.
		t = filepath.Clean(t) // drops a trailing separator, which would hide the last element
		rest := filepath.Base(t)
		dir := filepath.Dir(t)
		for strings.Contains(dir, "*") {
			rest = filepath.Join(filepath.Base(dir), rest)
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
		absPath, err := c.ResolvePath(dir, "")
		if err != nil {
			return "", err
		}
		// The returned glob keeps the spelling it was given: resolving
		// symlinked ancestors here would change every path callers display
		// (macOS /var -> /private/var, Windows 8.3 short names). A relative
		// glob anchors at the working directory, which the OS reports
		// resolved, so its spelling may differ from an absolute glob's;
		// pathIdentity in GetTemplatesPath gives both one identity.
		return filepath.Join(absPath, rest), nil
	}
	// Literal paths keep the spelling they were given: resolving symlinked
	// ancestors here would change every path callers display (macOS
	// /var -> /private/var, Windows 8.3 short names). Identity across
	// spellings is handled by pathIdentity in GetTemplatesPath.
	return c.ResolvePath(t, "")
}

// canonicalDir resolves symlinks in dir, or returns dir unchanged when it
// cannot be resolved. Results are memoized in cache, which is scoped to one
// GetTemplatesPath call so a changed file system is never served stale.
func canonicalDir(dir string, cache map[string]string) string {
	if canonical, ok := cache[dir]; ok {
		return canonical
	}
	canonical := dir
	if resolved, err := evalSymlinks(dir); err == nil {
		canonical = resolved
	}
	cache[dir] = canonical
	return canonical
}

// pathIdentity is the key used to tell whether two spellings name the same
// template: the path with symlinked ancestors resolved. It is only a
// comparison key; returned paths keep the spelling they were given.
func (c *DiskCatalog) pathIdentity(path string, canonicalDirs map[string]string) string {
	if c.templatesFS != nil || !filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(canonicalDir(filepath.Dir(path), canonicalDirs), filepath.Base(path))
}

// findGlobPathMatches returns the matched files from a glob path
func (c *DiskCatalog) findGlobPathMatches(absPath string, processed map[string]struct{}) ([]string, error) {
	var err error
	var matches []string

	// Files below a matched directory are checked for directory exclusions
	// relative to the glob's non-wildcard search root, not relative to the
	// matched directory itself. Otherwise a match of an excluded directory
	// (helpers, .git, .github) would become its own root and its files would
	// be loaded even though plain traversal of the search root excludes them.
	var searchRoot string

	if c.templatesFS != nil {
		// Compute the path relative to the templates directory using
		// canonical containment instead of a lexical TrimPrefix. The previous
		// strings.TrimPrefix(absPath, c.templatesDirectory) would, for a
		// templatesDirectory like "/foo" and an absPath like
		// "/foo-evil/x*.yaml", silently truncate to "-evil/x*.yaml" — a
		// sibling-prefix bug equivalent to the one fixed across the rest of
		// the codebase. With canonical containment the sibling-prefix case
		// no longer aliases into the embedded FS root.
		relPath := absPath
		if c.templatesDirectory != "" && filepathutil.IsPathWithinDirectory(absPath, c.templatesDirectory) {
			if rel, relErr := filepath.Rel(c.templatesDirectory, absPath); relErr == nil && rel != "." {
				relPath = rel
			}
		}
		// fs.FS always uses forward slashes.
		relPath = filepath.ToSlash(relPath)
		relPath = strings.TrimPrefix(relPath, "/")
		matches, err = fs.Glob(c.templatesFS, relPath)
		// The walk paths are relative to the FS root, so the search root
		// must come from the normalized glob: an absolute root could not be
		// related to them and every matched directory would look excluded.
		searchRoot = globSearchRoot(relPath)
	} else {
		matches, err = filepath.Glob(absPath)
		searchRoot = globSearchRoot(absPath)
	}

	if err != nil {
		return nil, err
	}

	results := make([]string, 0, len(matches))
	var dirErrs []error
	for _, match := range matches {
		// A wildcard that matches a directory stands for the templates in it.
		if c.isDirectory(match) {
			// A glob match is not the search root. Exclude it before
			// walking so an unreadable excluded directory is never opened.
			if isExcludedBelowRoot(match, searchRoot) {
				continue
			}
			dirMatches, dirErr := c.findDirectoryMatches(match, processed, searchRoot)
			results = append(results, dirMatches...)
			if dirErr != nil {
				dirErrs = append(dirErrs, dirErr)
			}
			continue
		}
		// A glob is a directory listing with a pattern, so it selects the
		// same files the walk does. A README, a payload or any other file that
		// happens to match the pattern is not a template: appending it made the
		// loader read it and fail to parse it, and the scan then reported an
		// error for a file the same directory given as a path never loads.
		// The exclusion is checked against the path relative to the glob's
		// search root, as the walk does, so a search root that is itself named
		// like an excluded directory does not exclude every match below it.
		checkPath := match
		if rel, relErr := filepath.Rel(searchRoot, match); relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			checkPath = rel
		}
		if !config.IsTemplateWithRoot(checkPath, "") {
			continue
		}
		if _, ok := processed[match]; !ok {
			processed[match] = struct{}{}
			results = append(results, match)
		}
	}

	return results, stderrors.Join(dirErrs...)
}

func isExcludedBelowRoot(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	sep := string(filepath.Separator)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+sep) {
		return false
	}
	for component := range strings.SplitSeq(rel, sep) {
		if config.IsExcludedDirectory(component) {
			return true
		}
	}
	return false
}

// isDirectory reports whether path is a directory of the catalog's file system.
func (c *DiskCatalog) isDirectory(path string) bool {
	var (
		info fs.FileInfo
		err  error
	)
	if c.templatesFS != nil {
		info, err = fs.Stat(c.templatesFS, path)
	} else {
		info, err = os.Stat(path)
	}
	return err == nil && info.IsDir()
}

// findFileMatches finds if a path is an absolute file. If the path
// is a file, it returns true otherwise false with no errors.
func (c *DiskCatalog) findFileMatches(absPath string, processed map[string]struct{}) (match string, matched bool, err error) {
	if c.templatesFS != nil {
		absPath = strings.Trim(absPath, "/")
	}
	var info fs.File
	if c.templatesFS == nil {
		info, err = os.Open(absPath)
	} else {
		// If we were given no path, then it's not a file, it's the root, and we can quietly return.
		if absPath == "" {
			return "", false, nil
		}

		info, err = c.templatesFS.Open(absPath)
	}
	if err != nil {
		return "", false, err
	}
	defer func() {
		_ = info.Close()
	}()
	stat, err := info.Stat()
	if err != nil {
		return "", false, err
	}
	if !stat.Mode().IsRegular() {
		return "", false, nil
	}
	if _, ok := processed[absPath]; !ok {
		processed[absPath] = struct{}{}
		return absPath, true, nil
	}
	return "", true, nil
}

// globSearchRoot returns the directory portion of a glob pattern that
// contains no wildcards. It is the root directory exclusions are applied
// against when a wildcard match expands a directory.
func globSearchRoot(pattern string) string {
	root := pattern
	for strings.Contains(root, "*") {
		parent := filepath.Dir(root)
		if parent == root {
			break
		}
		root = parent
	}
	return root
}

// findDirectoryMatches finds matches for templates from a directory.
// Directory exclusions are applied relative to searchRoot, which is the
// walked directory itself for a literal path and the glob's non-wildcard
// search root for a wildcard-matched directory.
func (c *DiskCatalog) findDirectoryMatches(absPath string, processed map[string]struct{}, searchRoot string) ([]string, error) {
	var results []string
	var err error
	// A directory that cannot be read, or an entry that vanished mid-walk, is
	// collected instead of dropped: silently skipping it made a scan miss
	// templates and let -validate pass a tree it could not read.
	var walkErrs []error
	collectWalkError := func(walkErr error) {
		if walkErr != nil {
			walkErrs = append(walkErrs, walkErr)
		}
	}
	if c.templatesFS == nil {
		walkPath := absPath
		resolvedRoot := false
		// filepath.WalkDir does not follow a symlink at its root, so a
		// symlinked directory would contribute no templates. Resolve the
		// link and walk its target instead, keeping the returned paths
		// under the matched name.
		if info, statErr := os.Lstat(absPath); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			if resolved, resolveErr := filepath.EvalSymlinks(absPath); resolveErr == nil {
				if resolvedInfo, err := os.Stat(resolved); err == nil && resolvedInfo.IsDir() {
					walkPath = resolved
					resolvedRoot = true
				}
			}
		}
		err = filepath.WalkDir(
			walkPath,
			func(path string, d fs.DirEntry, err error) error {
				// continue on errors, but report them
				if err != nil {
					collectWalkError(err)
					return nil
				}
				if d.IsDir() {
					// No template comes from these, so their read errors are not
					// the gate's business and reading them is wasted work.
					if path != walkPath && config.IsExcludedDirectory(d.Name()) {
						return fs.SkipDir
					}
					return nil
				}
				if resolvedRoot {
					if rel, relErr := filepath.Rel(walkPath, path); relErr == nil {
						path = filepath.Join(absPath, rel)
					}
				}
				if config.IsTemplateWithRoot(path, searchRoot) {
					if _, ok := processed[path]; !ok {
						results = append(results, path)
						processed[path] = struct{}{}
					}
				}
				return nil
			},
		)
	} else {
		// For the special case of the root directory, we need to pass "." to `fs.WalkDir`.
		if absPath == "" {
			absPath = "."
		}
		absPath = strings.TrimSuffix(absPath, "/")

		err = fs.WalkDir(
			c.templatesFS,
			absPath,
			func(path string, d fs.DirEntry, err error) error {
				// continue on errors, but report them
				if err != nil {
					collectWalkError(err)
					return nil
				}
				// Walk paths from an fs.FS are relative, and
				// IsTemplateWithRoot applies its root only to absolute
				// paths. Check directory exclusions against the path
				// relative to the search root instead, so an excluded
				// directory below the root is rejected but the search
				// root's own name does not exclude everything below it.
				checkPath := path
				if rel, relErr := filepath.Rel(searchRoot, path); relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					checkPath = rel
				}
				if d.IsDir() {
					if path != absPath && config.IsExcludedDirectory(d.Name()) {
						return fs.SkipDir
					}
					return nil
				}
				if config.IsTemplateWithRoot(checkPath, "") {
					if _, ok := processed[path]; !ok {
						results = append(results, path)
						processed[path] = struct{}{}
					}
				}
				return nil
			},
		)
	}

	return results, stderrors.Join(append([]error{err}, walkErrs...)...)
}

// PrintDeprecatedPathsMsgIfApplicable prints a warning message if any
// deprecated paths are found. Unless mode is silent warning message is printed.
//
// Deprecated: No longer used since the official Nuclei Templates repository
// have restructured this a long time ago.
func PrintDeprecatedPathsMsgIfApplicable(isSilent bool) {
	if !updateutils.IsOutdated("v9.4.3", config.DefaultConfig.TemplateVersion) {
		return
	}
	if deprecatedPathsCounter > 0 && !isSilent {
		config.DefaultConfig.Logger.Print().Msgf("[%v] Found %v template[s] loaded with deprecated paths, update before v3 for continued support.\n", aurora.Yellow("WRN").String(), deprecatedPathsCounter)
	}
}
