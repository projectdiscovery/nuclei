package config

import (
	"os"
	"path/filepath"
	"strings"
)

// CanonicalTemplatesPath is the identity of a templates directory. A symlink
// and its target are the same directory, including while the target does not
// exist yet, so a lock and a reloaded version follow either name.
func CanonicalTemplatesPath(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	return resolveTemplatesPath(path, map[string]struct{}{})
}

func resolveTemplatesPath(path string, seen map[string]struct{}) string {
	abs, err := absoluteTemplatesPath(path)
	if err != nil {
		abs = path
	}
	abs = resolveComponents(abs)
	if _, ok := seen[abs]; ok {
		return abs
	}
	seen[abs] = struct{}{}

	dir := abs
	var missing []string
	for {
		info, err := os.Lstat(dir)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if resolved, err := filepath.EvalSymlinks(dir); err == nil {
					return filepath.Join(append([]string{resolved}, missing...)...)
				}
				target, readErr := os.Readlink(dir)
				if readErr != nil {
					return filepath.Join(append([]string{dir}, missing...)...)
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(dir), target)
				}
				resolvedTarget := resolveTemplatesPath(target, seen)
				return filepath.Join(append([]string{resolvedTarget}, missing...)...)
			}
			resolved := dir
			if r, err := filepath.EvalSymlinks(dir); err == nil {
				resolved = r
			}
			return filepath.Join(append([]string{resolved}, missing...)...)
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			return filepath.Join(append([]string{dir}, missing...)...)
		}
		missing = append([]string{filepath.Base(dir)}, missing...)
		dir = parent
	}
}

// absoluteTemplatesPath returns path as an absolute path with its . and ..
// components left in place. filepath.Abs cleans them, and a .. that follows a
// symlink has to be collapsed after the symlink is resolved.
func absoluteTemplatesPath(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}

	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}

	return wd + string(filepath.Separator) + path, nil
}

// resolveComponents resolves the symlinks in an absolute path as it walks it, so
// a .. collapses the directory it really names. With R/a/jump pointing at
// R/b/deep, R/a/jump/../x is R/b/x: the kernel follows jump before the .., and a
// comparison that cleaned the path first would read R/a/x and treat two
// different directories as the same root.
func resolveComponents(abs string) string {
	// A path may be written with forward slashes on Windows; the components are
	// split on the separator of the running system.
	abs = filepath.FromSlash(abs)
	volume := filepath.VolumeName(abs)
	current := volume + string(filepath.Separator)
	rest := strings.TrimPrefix(abs[len(volume):], string(filepath.Separator))

	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		switch part {
		case "", ".":
			continue
		case "..":
			if parent := filepath.Dir(current); parent != current {
				current = parent
			}

			continue
		}

		next := filepath.Join(current, part)
		// Only a component that is a symlink has to be resolved: EvalSymlinks
		// walks the whole path it is given, and doing that for every component
		// walks the root once per level.
		if info, err := os.Lstat(next); err == nil && info.Mode()&os.ModeSymlink != 0 {
			if resolved, err := filepath.EvalSymlinks(next); err == nil {
				current = resolved

				continue
			}
		}
		current = next
	}

	return current
}
