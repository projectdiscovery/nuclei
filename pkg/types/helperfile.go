package types

import (
	"os"
	"path/filepath"

	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
)

// ResolveHelperFilePath returns the absolute path the default helper file
// loader opens for helperFile, and whether that path identifies the file's
// content.
//
// It answers false when a custom LoadHelperFileFunction is set, because its
// content is not the file on disk, and when the sandbox rules refuse the file:
// the loader's own error is then the one the caller should report.
func (options *Options) ResolveHelperFilePath(helperFile, templatePath string) (string, bool) {
	if options.LoadHelperFileFunction != nil {
		return "", false
	}
	if !options.AllowLocalFileAccess {
		absPath, err := options.GetValidAbsPath(helperFile, templatePath)
		if err != nil {
			return "", false
		}
		// the loader refuses a hard-linked file after resolving it, so a cache
		// key must not exist for one
		if filepathutil.IsHardLinkedRegularFile(absPath) {
			return "", false
		}
		return absPath, true
	}
	// With unrestricted local access the default loader opens the path as it
	// was given, relative to the working directory. It is joined without
	// cleaning: a ".." or a symlink in the path is resolved by the kernel when
	// the file is opened, and cleaning it here could name another file.
	if filepath.IsAbs(helperFile) {
		return helperFile, true
	}
	// a path that starts with a separator but is not absolute is resolved
	// against the root of the current drive on Windows, which joining it to
	// the working directory would not reproduce
	if helperFile != "" && (helperFile[0] == '/' || helperFile[0] == '\\') {
		return "", false
	}
	workingDir, err := os.Getwd()
	if err != nil {
		return "", false
	}
	return workingDir + string(filepath.Separator) + helperFile, true
}
