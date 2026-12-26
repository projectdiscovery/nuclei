package protocolstate

import (
	"os"
	"path/filepath"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	"github.com/projectdiscovery/rod/lib/launcher"
	fileutil "github.com/projectdiscovery/utils/file"
)

// AllowedFileRoots returns filesystem roots that template execution may access.
// Templates dir and the per-scan temp dir are always included. When -lfa is
// enabled the current working directory and any configured AllowedPaths are
// added as well. The config dir is never included: it holds the template
// signing key and reporting secrets.
func AllowedFileRoots(options *types.Options) []string {
	roots := make([]string, 0, 6)
	if templateDir := config.DefaultConfig.GetTemplateDir(); templateDir != "" {
		roots = append(roots, canonicalRoot(templateDir))
	}
	// Only the per-scan temp dir nuclei created is allowlisted, never the
	// shared system temp dir: on Linux that is /tmp, which holds other users'
	// and other programs' files.
	if options != nil {
		if tempDir := GetTemporaryDirectory(options.ExecutionId); tempDir != "" {
			roots = append(roots, canonicalRoot(tempDir))
		}
	}
	// StoreResponseDir defaults to a relative "output" folder, so it is only a
	// real root once response storing is actually requested. Adding it
	// unconditionally would make the sandbox create an unused output dir.
	if options != nil && options.StoreResponse && options.StoreResponseDir != "" {
		roots = append(roots, canonicalRoot(options.StoreResponseDir))
	}
	if options == nil || !IsLfaAllowed(options) {
		return uniqueRoots(roots)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		roots = append(roots, canonicalRoot(cwd))
	}
	if options != nil {
		// Merge the paths passed directly on options with any recorded for this
		// execution id, so execution-id-only callers (that build a bare
		// *types.Options with just ExecutionId) still honour --allowed-paths.
		allowed := append([]string(nil), options.AllowedPaths...)
		allowed = append(allowed, GetAllowedPaths(options.ExecutionId)...)
		for _, allowedPath := range allowed {
			if allowedPath == "" {
				continue
			}
			roots = append(roots, canonicalRoot(allowedPath))
		}
	}
	return uniqueRoots(roots)
}

// SandboxFileRoots returns the roots the OS-level sandbox must leave usable.
// It is deliberately wider than AllowedFileRoots: landlock restricts the whole
// process, so it also has to cover the paths nuclei itself was told to read and
// write (target lists, outputs, exports, resume state, template paths) plus the
// working directory. Template code does not gain access to any of these, since
// javascript/code file access is still checked against AllowedFileRoots.
func SandboxFileRoots(options *types.Options) []string {
	roots := AllowedFileRoots(options)
	// nuclei itself keeps working files in the system temp dir (the per-scan
	// dir, the headless browser profile, the dedupe db, update locks), so
	// the process sandbox must keep it usable. Templates still cannot reach
	// it: their access is checked against AllowedFileRoots.
	if tempDir := os.TempDir(); tempDir != "" {
		roots = append(roots, canonicalRoot(tempDir))
	}
	if options == nil {
		return uniqueRoots(roots)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		roots = append(roots, canonicalRoot(cwd))
	}
	return uniqueRoots(roots)
}

// SandboxReadOnlyPaths returns existing input files or directories that nuclei
// itself reads (target lists, templates, workflows, secrets, replay files,
// client certs). Granting these read-only instead of making their parent
// directories writable prevents flags like -l ~/targets.txt from exposing
// $HOME for writes.
func SandboxReadOnlyPaths(options *types.Options) []string {
	if options == nil {
		return nil
	}
	inputs := []string{
		options.TargetsFilePath,
		options.ReportingConfig,
		options.ScanUploadFile,
		options.ReplayFile,
		options.ClientCertFile,
		options.ClientKeyFile,
		options.ClientCAFile,
	}
	inputs = append(inputs, options.Templates...)
	inputs = append(inputs, options.Workflows...)
	inputs = append(inputs, options.SecretsFile...)
	roots := make([]string, 0, len(inputs))
	for _, path := range inputs {
		if path == "" {
			continue
		}
		roots = append(roots, canonicalRoot(path))
	}
	return uniqueRoots(roots)
}

// SandboxOwnedFileRoots returns directories nuclei manages itself and must be
// able to create: its templates, config, state and cache dirs, the go-rod
// browser cache, and any output destination the user asked for. They are kept
// out of AllowedFileRoots so template code cannot read nuclei's own state.
func SandboxOwnedFileRoots(options *types.Options) []string {
	roots := make([]string, 0, 8)
	for _, dir := range []string{
		config.DefaultConfig.GetTemplateDir(),
		config.DefaultConfig.GetConfigDir(),
		config.DefaultConfig.GetStateDir(),
		config.DefaultConfig.GetCacheDir(),
		launcher.DefaultBrowserDir,
	} {
		if dir != "" {
			roots = append(roots, canonicalRoot(dir))
		}
	}
	if options == nil {
		return uniqueRoots(roots)
	}
	if options.Headless {
		roots = append(roots, browserProfileRoots()...)
	}
	outputs := []string{
		options.Output,
		options.Resume,
		options.JSONExport,
		options.JSONLExport,
		options.MarkdownExportDirectory,
		options.SarifExport,
		options.CSVExport,
		options.PDFExport,
		options.TraceLogFile,
		options.ErrorLogFile,
		options.ProjectPath,
		options.PlanFile,
		options.RunPlanFile,
		options.StoreEvents,
	}
	if options.StoreResponse {
		outputs = append(outputs, options.StoreResponseDir)
	}
	for _, path := range outputs {
		if path == "" {
			continue
		}
		roots = append(roots, canonicalRoot(containingDir(path)))
	}
	return uniqueRoots(roots)
}

// browserProfileRoots returns the profile directories chrome uses for its
// crash-report database and fallback profile, even when nuclei passes
// -user-data-dir (and when go-rod probes a cached browser without it). Denying
// these makes chrome_crashpad_handler abort, go-rod conclude the browser is
// broken, and re-download it on every run. Only the landlock sandbox consumes
// these paths.
func browserProfileRoots() []string {
	configDir, err := os.UserConfigDir()
	if err != nil || configDir == "" {
		return nil
	}
	roots := make([]string, 0, 4)
	for _, name := range []string{"chromium", "google-chrome", "google-chrome-for-testing", "google-chrome-for-testing-headless"} {
		roots = append(roots, canonicalRoot(filepath.Join(configDir, name)))
	}
	return roots
}

// containingDir returns path when it is an existing directory and its parent
// otherwise, so a not-yet-created output file still grants its target folder.
func containingDir(path string) string {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return path
	}
	return filepath.Dir(path)
}

func canonicalRoot(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(abs)
}

func uniqueRoots(roots []string) []string {
	seen := make(map[string]struct{}, len(roots))
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		if root == "" {
			continue
		}
		if _, ok := seen[root]; ok {
			continue
		}
		seen[root] = struct{}{}
		out = append(out, root)
	}
	return out
}

func isPathAllowed(options *types.Options, cleanedPath string) bool {
	if configDir := config.DefaultConfig.GetConfigDir(); configDir != "" &&
		filepathutil.IsPathWithinAnyDirectory(cleanedPath, canonicalRoot(configDir)) {
		return false
	}
	return filepathutil.IsPathWithinAnyDirectory(cleanedPath, AllowedFileRoots(options)...)
}

func resolveAndCleanPath(filePath, baseDir string) (string, error) {
	return fileutil.ResolveNClean(filePath, baseDir)
}
