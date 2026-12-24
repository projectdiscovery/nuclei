package filepathutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// IsPathWithinDirectory returns true when path resolves inside directory.
// Both values are canonicalized to handle symlinks and platform-specific case rules.
//
// An empty path or empty directory always returns false; callers that want to
// anchor on the working directory must pass it explicitly via os.Getwd().
func IsPathWithinDirectory(path string, directory string) bool {
	if path == "" || directory == "" {
		return false
	}

	canonicalPath := canonicalizePath(path)
	canonicalDirectory := canonicalizePath(directory)

	relativePath, err := filepath.Rel(canonicalDirectory, canonicalPath)
	if err != nil {
		return false
	}
	return relativePath == "." || (relativePath != ".." && !strings.HasPrefix(relativePath, ".."+string(filepath.Separator)))
}

// PathsResolveToSameLocation reports whether two paths resolve to the same
// location even if the final file has not been created. It resolves existing
// symlinked parents but does not compare the identities of hard links.
func PathsResolveToSameLocation(first, second string) bool {
	return first != "" && second != "" && canonicalizePath(first) == canonicalizePath(second)
}

// IsPathWithinAnyDirectory returns true when path resolves inside any directory.
func IsPathWithinAnyDirectory(path string, directories ...string) bool {
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		if IsPathWithinDirectory(path, directory) {
			return true
		}
	}
	return false
}

// IsHardLinkedRegularFile reports whether path, after resolving symlinks,
// refers to a regular file with more than one hard link. Non-regular files,
// nonexistent or dangling paths, and cases where the link count cannot be
// determined return false.
func IsHardLinkedRegularFile(path string) bool {
	if path == "" {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return false
	}
	if !info.Mode().IsRegular() {
		return false
	}
	n, ok := hardLinkCount(resolved, info)
	return ok && n > 1
}

func canonicalizePath(path string) string {
	canonicalPath, err := filepath.Abs(path)
	if err != nil {
		canonicalPath = filepath.Clean(path)
	}
	if resolvedPath, err := filepath.EvalSymlinks(canonicalPath); err == nil {
		canonicalPath = resolvedPath
	} else {
		canonicalPath = resolveExistingPathPrefix(canonicalPath)
	}
	canonicalPath = filepath.Clean(canonicalPath)
	if runtime.GOOS == "windows" {
		canonicalPath = strings.ToLower(canonicalPath)
	}
	return canonicalPath
}

func resolveExistingPathPrefix(path string) string {
	cleaned := filepath.Clean(path)
	current := cleaned
	var missing []string

	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return resolved
		}

		parent := filepath.Dir(current)
		if parent == current {
			return cleaned
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}
