package config

import (
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates/extensions"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	fileutil "github.com/projectdiscovery/utils/file"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

var (
	knownConfigFiles     = []string{"cves.json", "contributors.json", "TEMPLATES-STATS.json"}
	knownMiscDirectories = []string{".git", ".github", "helpers"}
	// TrustedTemplateDomains lists remote hosts allowed for remote templates without extra config.
	TrustedTemplateDomains = []string{"cloud.projectdiscovery.io"}
)

// TemplateFormat
type TemplateFormat uint8

const (
	YAML TemplateFormat = iota
	JSON
	Unknown
)

// GetKnownConfigFiles returns known config files.
func GetKnownConfigFiles() []string {
	return knownConfigFiles
}

// IsKnownConfigFile returns true if the base name of fpath is exactly one of
// the known config files. Names that only contain one of them, such as
// "cves.json.yaml", are not considered config files.
func IsKnownConfigFile(fpath string) bool {
	return slices.Contains(knownConfigFiles, filepath.Base(filepath.FromSlash(fpath)))
}

// GetKnownMiscDirectories returns known misc directories with trailing slashes.
//
// The trailing slash ensures that directory matching is explicit and avoids
// falsely match files with similar names (e.g. "helpers" matching
// "some-helpers.yaml"), since [IsTemplate] checks against normalized full paths.
func GetKnownMiscDirectories() []string {
	trailedSlashDirs := make([]string, 0, len(knownMiscDirectories))
	for _, dir := range knownMiscDirectories {
		trailedSlashDirs = append(trailedSlashDirs, dir+string(os.PathSeparator))
	}

	return trailedSlashDirs
}

// templateExtension returns the lowercased extension of a template path or
// URL. A query string and a fragment are not part of a URL's path, so
// https://host/t.json?raw=1 is a JSON template, not an unknown format: the
// extension comes from the URL path, so a query string does not hide it.
//
// A URL that names the file only in its query, such as
// https://host/download?file=t.yaml, has no extension in its path, so the
// query decides: the first parameter naming a YAML or JSON file, so a later
// parameter (?file=t.yaml&raw=1) is not glued onto it and a dotted value
// (?ref=v1.2) does not hide the fragment. A fragment is never sent to the
// server, but a URL that names the file only there (https://host/download#t.yaml) has always been read as a
// format hint for an endpoint without an extension, so it stays the last
// fallback. Reading each part of the URL on its own is what keeps a fragment
// from leaving the query's name as ".yaml#top", which is no extension at all.
//
// The URL is never rewritten here because it is fetched as written, and
// classification and decoding both read the extension through this function,
// so a URL cannot be accepted as a template and then fail to decode for want
// of a format.
func templateExtension(pathOrURL string) string {
	if parsed, err := url.Parse(pathOrURL); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		if ext := strings.ToLower(filepath.Ext(parsed.Path)); ext != "" {
			return ext
		}
		for param := range strings.SplitSeq(parsed.RawQuery, "&") {
			if ext := strings.ToLower(filepath.Ext(param)); slices.Contains(GetSupportTemplateFileExtensions(), ext) {
				return ext
			}
		}
		if ext := strings.ToLower(filepath.Ext(parsed.Fragment)); ext != "" {
			return ext
		}
		return strings.ToLower(filepath.Ext(parsed.RawQuery))
	}
	return strings.ToLower(filepath.Ext(pathOrURL))
}

// GetTemplateFormatFromExt returns template format
func GetTemplateFormatFromExt(filePath string) TemplateFormat {
	fileExt := templateExtension(filePath)
	switch fileExt {
	case extensions.JSON:
		return JSON
	case extensions.YAML:
		return YAML
	default:
		return Unknown
	}
}

// GetSupportTemplateFileExtensions returns all supported template file extensions
func GetSupportTemplateFileExtensions() []string {
	return []string{extensions.YAML, extensions.JSON}
}

// IsTemplateURL reports whether rawURL points at a template file. The
// extension is read from the URL path and compared case-insensitively, because
// the path itself is case-sensitive on the server and must be left untouched.
// templateExtension is the same rule the parser uses to pick a decoder, so a
// URL accepted here always has a format to decode with.
func IsTemplateURL(rawURL string) bool {
	return slices.Contains(GetSupportTemplateFileExtensions(), templateExtension(rawURL))
}

// IsRemoteTemplateURL reports whether rawURL is an http(s) URL targeting a supported template file.
func IsRemoteTemplateURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
		return false
	}
	return IsTemplateURL(rawURL)
}

// EffectiveRemoteTemplateDomains returns configured domains combined with built-in trusted domains.
func EffectiveRemoteTemplateDomains(configured []string) []string {
	return slices.Concat(configured, TrustedTemplateDomains)
}

// ValidateRemoteTemplateURL validates that rawURL uses http(s) and targets
// a host present in remoteTemplateDomainList.
func ValidateRemoteTemplateURL(rawURL string, remoteTemplateDomainList []string) error {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if !strings.EqualFold(parsedURL.Scheme, "http") && !strings.EqualFold(parsedURL.Scheme, "https") {
		return fmt.Errorf("remote template URL %s has an unsupported scheme %q", rawURL, parsedURL.Scheme)
	}
	if !isAllowedRemoteTemplateHost(parsedURL, remoteTemplateDomainList) {
		return fmt.Errorf("remote template URL host (%s) is not present in the `remote-template-domain` list in nuclei config", parsedURL.Host)
	}
	return nil
}

// ValidateRemoteTemplateStepURL validates that rawURL targets an http(s) template file
// hosted on an allowlisted remote template domain.
func ValidateRemoteTemplateStepURL(rawURL string, remoteTemplateDomainList []string) error {
	if !IsRemoteTemplateURL(rawURL) {
		return fmt.Errorf("remote template URL %s has an unsupported scheme or format", rawURL)
	}
	return ValidateRemoteTemplateURL(rawURL, remoteTemplateDomainList)
}

// isAllowedRemoteTemplateHost reports whether the host of the URL is in the
// allowlist. Host names are case-insensitive. An entry without a port admits
// only the scheme's default port, so another service on the same host needs
// its own entry; an entry with a port admits exactly that port.
func isAllowedRemoteTemplateHost(parsedURL *url.URL, remoteTemplateDomainList []string) bool {
	hostname := parsedURL.Hostname()
	port := parsedURL.Port()
	if port == "" {
		port = defaultRemoteTemplatePort(parsedURL.Scheme)
	}
	for _, entry := range remoteTemplateDomainList {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		entryHost, entryPort := splitAllowlistEntry(entry)
		if !strings.EqualFold(entryHost, hostname) {
			continue
		}
		if entryPort == "" {
			if port == defaultRemoteTemplatePort(parsedURL.Scheme) {
				return true
			}
			continue
		}
		if entryPort == port {
			return true
		}
	}
	return false
}

// defaultRemoteTemplatePort returns the default port for an http(s) scheme.
func defaultRemoteTemplatePort(scheme string) string {
	if strings.EqualFold(scheme, "http") {
		return "80"
	}
	return "443"
}

// splitAllowlistEntry splits a host or host:port allowlist entry into host and
// optional port, stripping brackets from bare IPv6 literals.
func splitAllowlistEntry(entry string) (string, string) {
	if host, port, err := net.SplitHostPort(entry); err == nil {
		return host, port
	}
	return strings.Trim(entry, "[]"), ""
}

// IsTemplate returns true if the file is a template based on its path.
// It used by goflags and other places to filter out non-template files.
func IsTemplate(fpath string) bool {
	return IsTemplateWithRoot(fpath, "")
}

// IsExcludedDirectory reports whether a directory name is one templates are
// never loaded from. A walk can skip such a directory instead of reporting the
// errors it hits inside it, since no template can come from there.
func IsExcludedDirectory(name string) bool {
	for _, excluded := range knownMiscDirectories {
		if strings.EqualFold(name, excluded) {
			return true
		}
	}
	return false
}

// IsTemplateWithRoot returns true if the file is a template based on its path
// and root directory. If rootDir is provided, it checks for excluded
// directories relative to the root.
func IsTemplateWithRoot(fpath, rootDir string) bool {
	// the extension is read from the path as given: FromSlash rewrites a
	// remote URL's slashes on Windows, which would hide the extension behind
	// the query string
	fext := templateExtension(fpath)
	fpath = filepath.FromSlash(fpath)
	fname := filepath.Base(fpath)

	if IsKnownConfigFile(fname) {
		return false
	}

	var pathToCheck string
	if rootDir != "" {
		if filepath.IsAbs(fpath) {
			rel, err := filepath.Rel(rootDir, fpath)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				pathToCheck = rel
			} else {
				pathToCheck = fpath
			}
		} else {
			pathToCheck = fpath
		}
	} else {
		pathToCheck = fpath
	}

	// Only check components if pathToCheck is NOT absolute
	// This avoids false positives on parent directories for absolute paths
	if !filepath.IsAbs(pathToCheck) {
		for p := range strings.SplitSeq(pathToCheck, string(os.PathSeparator)) {
			for _, excluded := range knownMiscDirectories {
				if strings.EqualFold(p, excluded) {
					return false
				}
			}
		}
	}

	return stringsutil.EqualFoldAny(fext, GetSupportTemplateFileExtensions()...)
}

type template struct {
	ID string `json:"id" yaml:"id"`
}

// GetTemplateIDFromReader returns template id from reader
func GetTemplateIDFromReader(data io.Reader, filename string) (string, error) {
	var t template
	var err error
	switch GetTemplateFormatFromExt(filename) {
	case YAML:
		err = fileutil.UnmarshalFromReader(fileutil.YAML, data, &t)
	case JSON:
		err = fileutil.UnmarshalFromReader(fileutil.JSON, data, &t)
	}
	return t.ID, err
}

func getTemplateID(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", err
	}

	defer func() {
		_ = file.Close()
	}()
	return GetTemplateIDFromReader(file, filePath)
}

// readTemplatesIndexFile parses the index written by WriteTemplatesIndex.
//
// A record must hold exactly a template id and a template path. A record with
// more fields comes from a file this package did not write, and its second
// field is a truncated path, so the reader rejects the file and the caller
// rebuilds the index instead of dropping entries in silence.
func readTemplatesIndexFile(indexFile string) (map[string]string, error) {
	file, err := os.Open(indexFile)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = file.Close()
	}()

	reader := csv.NewReader(file)
	// The reader enforces the shape, so a record that is not exactly an id and
	// a path fails the parse with its line number instead of being dropped.
	reader.FieldsPerRecord = 2
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("index file %q is empty", indexFile)
	}

	index := make(map[string]string, len(records))
	for _, record := range records {
		// Normalize path for consistent comparison (handles Windows path issues)
		normalizedPath := filepath.Clean(record[1])
		// Validate that the file actually exists (prevents stale entries from deleted files on Windows)
		if fileutil.FileExists(normalizedPath) {
			index[record[0]] = normalizedPath
			continue
		}
		// A record that names a path the disk does not have means this cache is
		// out of date, or that its path did not survive the round trip. Either
		// way the caller has to rebuild: handing back the rest would answer for
		// an index this file no longer describes.
		return nil, fmt.Errorf("index record %q names a path that is not on disk: %q", record[0], normalizedPath)
	}

	return index, nil
}

// GetTemplatesIndexFile returns map[template-id]: template-file-path
func GetNucleiTemplatesIndex() (map[string]string, error) {
	DefaultConfig.m.Lock()
	defer DefaultConfig.m.Unlock()

	indexFile := DefaultConfig.getTemplateIndexFilePathLocked()
	malformed := false
	if fileutil.FileExists(indexFile) {
		index, err := readTemplatesIndexFile(indexFile)
		if err == nil {
			return index, nil
		}

		// The index is derived data, so a file this reader cannot trust is
		// rebuilt from the templates on disk rather than used in part.
		malformed = true
		DefaultConfig.Logger.Error().Msgf("failed to read index file %q, rebuilding it: %v", indexFile, err)
	}

	index := map[string]string{}

	ignoreDirs := DefaultConfig.GetAllCustomTemplateDirs()

	// The walk runs on the root the catalog opens: a symlink retargeted since the
	// root was configured would otherwise leave the walk reading the old target.
	root := DefaultConfig.getTemplateDirLocked()

	// empty index if templates are not installed
	if !fileutil.FolderExists(root) {
		return index, nil
	}
	skipped := false
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			skipped = true
			DefaultConfig.Logger.Verbose().Msgf("failed to walk path=%v err=%v", path, err)
			return nil
		}
		if d.IsDir() || !IsTemplateWithRoot(path, root) || filepathutil.IsPathWithinAnyDirectory(path, ignoreDirs...) {
			return nil
		}
		// Only a regular file can be a template. Reading a named pipe or a device
		// blocks until someone opens the other end, and the config lock is held
		// for this walk, so the walk must not open one. Stat does not open.
		info, statErr := os.Stat(path)
		if statErr != nil {
			skipped = true
			DefaultConfig.Logger.Verbose().Msgf("failed to stat template path=%v err=%v", path, statErr)
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		// Normalize path for consistent comparison (handles Windows path issues)
		normalizedPath := filepath.Clean(path)
		// get template id from file
		id, err := getTemplateID(normalizedPath)
		if err != nil || id == "" {
			skipped = true
			DefaultConfig.Logger.Verbose().Msgf("failed to get template id from file=%v got id=%v err=%v", normalizedPath, id, err)
			return nil
		}
		index[id] = normalizedPath
		return nil
	})
	if err != nil {
		return index, err
	}
	// Only persist a complete rebuild. A walk that skipped entries would bake
	// the gaps into a well-formed index that later reads never rebuild.
	if malformed && !skipped {
		if writeErr := DefaultConfig.writeTemplatesIndexLocked(index); writeErr != nil {
			DefaultConfig.Logger.Error().Msgf("failed to write rebuilt templates index %q: %v", indexFile, writeErr)
		}
	}
	return index, nil
}
