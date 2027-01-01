package file

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	fileutil "github.com/projectdiscovery/utils/file"
	folderutil "github.com/projectdiscovery/utils/folder"
)

// getInputPaths parses the specified input paths and returns a compiled
// list of finished absolute paths to the files evaluating any allowlist, denylist,
// glob, file or folders, etc.
func (request *Request) getInputPaths(ctx context.Context, target string, callback func(string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	processed := make(map[string]struct{})

	// Remote SMB targets (UNC / smb://) — issue #6142 bridge.
	if IsSMBPath(target) {
		basePath := smbValidationBasePath(target)
		return request.enumerateSMBInputs(ctx, target, func(path string) error {
			if _, ok := processed[path]; ok {
				return nil
			}
			if !request.validateSMBPath(basePath, path) {
				return nil
			}
			processed[path] = struct{}{}
			return callInputPath(ctx, callback, path)
		})
	}

	// Template input includes a wildcard. A pattern is expanded in both modes:
	// no-recursive limits how far a directory walk goes, it does not turn a
	// pattern into a literal path.
	if hasGlobMeta(target) {
		matched, err := request.findGlobPathMatches(ctx, target, processed, callback)
		switch {
		case err == nil && matched:
			return nil
		case err == nil:
			// A pattern that matches nothing and names no existing path scans
			// nothing, as before. When the literal path does exist, it is a file
			// whose name holds a metacharacter and is handled below.
			if _, statErr := os.Stat(target); statErr != nil {
				return nil
			}
		case errors.Is(err, filepath.ErrBadPattern):
			// A malformed pattern is an error only when no file holds the literal
			// name, e.g. report[1.txt is a valid file name that Glob rejects.
			if _, statErr := os.Stat(target); statErr != nil {
				return errors.Wrap(err, "could not find glob matches")
			}
		default:
			return errors.Wrap(err, "could not find glob matches")
		}
	}

	// Template input is either a file or a directory
	file, err := request.findFileMatches(ctx, target, processed, callback)
	if err != nil {
		return errors.Wrap(err, "could not find file")
	}
	if file {
		return nil
	}
	// Walk the directory: every file below it, or only the files it holds
	// itself with no-recursive.
	if err := request.findDirectoryMatches(ctx, target, target, processed, callback); err != nil {
		return errors.Wrap(err, "could not find directory matches")
	}
	return nil
}

// hasGlobMeta reports whether the path holds a glob metacharacter that
// filepath.Glob acts on.
func hasGlobMeta(path string) bool {
	return strings.ContainsAny(path, "*?[")
}

// globBase returns the directory the pattern is resolved against, which is the
// deepest directory of the pattern that holds no metacharacter. Relative
// denylist rules are matched against it, so they keep working for a glob
// input.
func globBase(pattern string) string {
	dir := pattern
	for hasGlobMeta(dir) {
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		// The pattern's own directory is the best base available.
		return filepath.Dir(pattern)
	}
	return dir
}

// findGlobPathMatches returns the matched files from a glob path. It reports
// whether the pattern matched anything at all.
func (request *Request) findGlobPathMatches(ctx context.Context, absPath string, processed map[string]struct{}, callback func(string) error) (bool, error) {
	matches, err := filepath.Glob(absPath)
	if err != nil {
		return false, errors.Wrap(err, "wildcard found, but unable to glob")
	}
	// A relative denylist rule is resolved against the directory the pattern
	// names, not against the pattern text.
	base := globBase(absPath)
	matched := false
	for _, match := range matches {
		if err := ctx.Err(); err != nil {
			return matched, err
		}
		info, statErr := os.Stat(match)
		if statErr != nil {
			continue
		}
		matched = true
		// A directory matched by the pattern is walked like a directory input,
		// so `dir/*` also scans the files inside the directories it names.
		if info.IsDir() {
			if err := request.findDirectoryMatches(ctx, base, match, processed, callback); err != nil {
				return matched, err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if !request.validatePath(base, match, false) {
			continue
		}
		if _, ok := processed[match]; ok {
			continue
		}
		processed[match] = struct{}{}
		if err := callInputPath(ctx, callback, match); err != nil {
			return matched, err
		}
	}
	return matched, nil
}

// findFileMatches finds if a path is an absolute file. If the path
// is a file, it returns true otherwise false with no errors.
func (request *Request) findFileMatches(ctx context.Context, absPath string, processed map[string]struct{}, callback func(string) error) (bool, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	if _, ok := processed[absPath]; !ok {
		if !request.validatePath(absPath, absPath, false) {
			return false, nil
		}
		processed[absPath] = struct{}{}
		if err := callInputPath(ctx, callback, absPath); err != nil {
			return true, err
		}
	}
	return true, nil
}

// findDirectoryMatches finds matches for templates from a directory. absPath
// is the path relative denylist rules are resolved against, and root is the
// directory that is walked. With no-recursive only the files the root holds
// itself are returned: the walk never enters a subdirectory.
func (request *Request) findDirectoryMatches(ctx context.Context, absPath, root string, processed map[string]struct{}, callback func(string) error) error {
	err := filepath.WalkDir(
		root,
		func(path string, d fs.DirEntry, walkErr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			// continue on errors
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				if request.NoRecursive && path != root {
					return filepath.SkipDir
				}
				return nil
			}
			// a named pipe or device would block the open until a writer
			// appears, so only regular files, reached through any symlink, are
			// queued
			if info, statErr := os.Stat(path); statErr != nil || !info.Mode().IsRegular() {
				return nil
			}
			if !request.validatePath(absPath, path, false) {
				return nil
			}
			if _, ok := processed[path]; !ok {
				processed[path] = struct{}{}
				return callInputPath(ctx, callback, path)
			}
			return nil
		},
	)
	return err
}

func callInputPath(ctx context.Context, callback func(string) error, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if callback == nil {
		return nil
	}
	return callback(path)
}

// validateSMBPath normalizes an SMB display path into a separator-normalized
// share-relative path so validatePath can apply filename, directory, path,
// extension, and default-denylist rules without reading the local filesystem.
func (request *Request) validateSMBPath(basePath, displayPath string) bool {
	if _, denied := request.denyList[displayPath]; denied {
		gologger.Verbose().Msgf("Ignoring path %s due to denylist item %s\n", displayPath, displayPath)
		return false
	}
	if rule, denied := request.isInSMBDenyList(displayPath); denied {
		gologger.Verbose().Msgf("Ignoring path %s due to denylist item %s\n", displayPath, rule)
		return false
	}
	itemPath := displayPath
	if p, ok := smbValidationPath(displayPath); ok {
		itemPath = p
	}
	// Content-based MIME allowlists need remote file bytes that are not
	// available during path enumeration. Still enforce non-extension deny
	// rules (which always take precedence), and defer extension filtering so
	// MIME-targeted files are not dropped.
	if request.MimeType && len(request.mimeTypesChecks) > 0 {
		if rule, denied := request.isInNonExtensionDenyList(basePath, itemPath); denied {
			gologger.Verbose().Msgf("Ignoring path %s due to denylist item %s\n", itemPath, rule)
			return false
		}
		return true
	}
	return request.validatePath(basePath, itemPath, true)
}

// isInSMBDenyList matches denylist entries written as SMB paths (\\host\share\p,
// //host/share/p or smb://host/share/p) against an SMB display path, as the
// exact file or as a parent directory on the same host and share.
func (request *Request) isInSMBDenyList(displayPath string) (string, bool) {
	target, err := ParseSMBTarget(displayPath)
	if err != nil {
		return "", false
	}
	for rule := range request.denyList {
		if !IsSMBPath(rule) {
			continue
		}
		ruleTarget, err := ParseSMBTarget(rule)
		if err != nil {
			continue
		}
		if !strings.EqualFold(ruleTarget.Host, target.Host) || !strings.EqualFold(ruleTarget.Share, target.Share) {
			continue
		}
		// SMB paths ignore case, like the host and share above
		dir := ruleTarget.Path + "/"
		if ruleTarget.Path == "." || strings.EqualFold(ruleTarget.Path, target.Path) ||
			(len(target.Path) > len(dir) && strings.EqualFold(target.Path[:len(dir)], dir)) {
			return rule, true
		}
	}
	return "", false
}

func smbValidationBasePath(target string) string {
	basePath := string(os.PathSeparator)
	if isDirectorySMBTarget(target) {
		if p, ok := smbValidationPath(target); ok {
			basePath = p
			if !strings.HasSuffix(basePath, string(os.PathSeparator)) {
				basePath += string(os.PathSeparator)
			}
		}
	}
	return basePath
}

func smbValidationPath(raw string) (string, bool) {
	parsed, err := ParseSMBTarget(raw)
	if err != nil {
		return "", false
	}
	if parsed.Path == "" || parsed.Path == "." {
		return string(os.PathSeparator), true
	}
	return string(os.PathSeparator) + filepath.FromSlash(parsed.Path), true
}

// validatePath validates a file path for blacklist and whitelist options
func (request *Request) validatePath(absPath, item string, inArchive bool) bool {
	// path, filename, and directory deny rules always take precedence over
	// extension and MIME allowlists (and avoid reading denied files for MIME
	// detection).
	if rule, denied := request.isInNonExtensionDenyList(absPath, item); denied {
		gologger.Verbose().Msgf("Ignoring path %s due to denylist item %s\n", item, rule)
		return false
	}

	// extensions are matched case-insensitively, so IMG.JPG is treated like img.jpg
	extension := strings.ToLower(filepath.Ext(item))
	_, extensionListed := request.extensions[extension]
	// the list holds extensions and mime types, so a file whose extension is
	// not listed can still match a listed mime type below.
	extensionGateActive := false
	allowlistActive := len(request.extensions) > 0 || (!inArchive && request.MimeType && len(request.mimeTypesChecks) > 0)
	if allowlistActive && !extensionListed && !request.allExtensions {
		if !request.MimeType || len(request.mimeTypesChecks) == 0 || inArchive {
			return false
		}

		extensionGateActive = true
	}

	var (
		fileExists bool
		dataChunk  []byte
	)
	if !inArchive && request.MimeType && (len(request.mimeTypesChecks) > 0 || len(request.denyMimeTypesChecks) > 0) {
		// read first bytes once to evaluate MIME deny/allow rules
		fileExists = fileutil.FileExists(item)
		if fileExists {
			dataChunk, _ = readChunk(item)
			if len(request.denyMimeTypesChecks) > 0 && matchAnyMimeTypes(dataChunk, request.denyMimeTypesChecks) {
				return false
			}
		}
	}

	// extension check (explicit extensions override default extension denylist)
	if extensionListed {
		return true
	}

	if !inArchive && request.MimeType && fileExists {
		if len(request.mimeTypesChecks) > 0 && matchAnyMimeTypes(dataChunk, request.mimeTypesChecks) {
			return true
		}
	}

	if extensionGateActive {
		// the extension filter is active and neither the extension nor a mime
		// type matched, so the file is not a match
		return false
	}

	if matchingRule, ok := request.isInExtensionDenyList(item); ok {
		gologger.Verbose().Msgf("Ignoring path %s due to denylist item %s\n", item, matchingRule)
		return false
	}

	return true
}

// isInExtensionDenyList reports whether the extension of item is denied
// (case-insensitive).
func (request *Request) isInExtensionDenyList(item string) (string, bool) {
	extension := filepath.Ext(item)
	if _, ok := request.denyList[extension]; ok {
		return extension, true
	}
	if lower := strings.ToLower(extension); lower != "" {
		if _, ok := request.denyExtensions[lower]; ok {
			return lower, true
		}
	}
	return "", false
}

// isInNonExtensionDenyList checks the deny rules that name a file, a path or a
// directory. They are evaluated on their own so an extension rule cannot mask
// them.
func (request *Request) isInNonExtensionDenyList(absPath, item string) (string, bool) {
	// - full path is in deny list
	if _, ok := request.denyList[item]; ok {
		return item, true
	}

	// file is in a forbidden subdirectory
	filename := filepath.Base(item)
	fullPathWithoutFilename := strings.TrimSuffix(item, filename)
	relativePathWithFilename := strings.TrimPrefix(item, absPath)
	relativePath := strings.TrimSuffix(relativePathWithFilename, filename)

	// - filename is in deny list
	if _, ok := request.denyList[filename]; ok {
		return filename, true
	}

	// - relative path is in deny list
	if _, ok := request.denyList[relativePath]; ok {
		return relativePath, true
	}

	// relative path + filename are in the forbidden list
	if _, ok := request.denyList[relativePathWithFilename]; ok {
		return relativePathWithFilename, true
	}

	// root path + relative path are in the forbidden list
	if _, ok := request.denyList[fullPathWithoutFilename]; ok {
		return fullPathWithoutFilename, true
	}

	// check any progressive combined part of the relative and absolute path with filename for matches within rules prefixes
	if pathTreeItem, ok := request.isAnyChunkInDenyList(relativePath, false); ok {
		return pathTreeItem, true
	}
	if pathTreeItem, ok := request.isAnyChunkInDenyList(item, true); ok {
		return pathTreeItem, true
	}

	return "", false
}

func readChunk(fileName string) ([]byte, error) {
	r, err := os.Open(fileName)
	if err != nil {
		return nil, err
	}

	defer func() {
		_ = r.Close()
	}()

	var buff [1024]byte
	// a file shorter than the buffer is not an error here: ReadFull has already
	// copied its bytes, and magic-number detection only needs the first few
	n, err := io.ReadFull(r, buff[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return buff[:n], nil
}

func (request *Request) isAnyChunkInDenyList(path string, splitWithUtils bool) (string, bool) {
	var paths []string

	if splitWithUtils {
		pathInfo, _ := folderutil.NewPathInfo(path)
		paths, _ = pathInfo.Paths()
	} else {
		pathTree := strings.Split(path, string(os.PathSeparator))
		for i := range pathTree {
			paths = append(paths, filepath.Join(pathTree[:i]...))
		}
	}
	for _, pathTreeItem := range paths {
		if _, ok := request.denyList[pathTreeItem]; ok {
			return pathTreeItem, true
		}
	}

	return "", false
}
