package protocolstate_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestAllowedFileRootsAlwaysIncludesTemplatesAndScanTemp(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)
	scanTemp := t.TempDir()
	protocolstate.SetTemporaryDirectory(t.Name(), scanTemp)
	t.Cleanup(func() { protocolstate.SetTemporaryDirectory(t.Name(), "") })

	roots := protocolstate.AllowedFileRoots(&types.Options{ExecutionId: t.Name()})
	require.NotEmpty(t, roots)
	require.True(t, rootListContains(roots, templatesDir), "templates dir must be in allowlist: %v", roots)
	require.True(t, rootListContains(roots, scanTemp), "per-scan temp dir must be in allowlist: %v", roots)
}

// The shared system temp dir (/tmp on Linux) holds other users' and other
// programs' files, so templates must not reach it. Only the per-scan dir is
// allowed, while the process sandbox still keeps the system temp dir usable.
func TestSystemTempDirIsNotTemplateReadable(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)
	scanTemp := t.TempDir()
	protocolstate.SetTemporaryDirectory(t.Name(), scanTemp)
	t.Cleanup(func() { protocolstate.SetTemporaryDirectory(t.Name(), "") })

	opts := &types.Options{ExecutionId: t.Name()}
	roots := protocolstate.AllowedFileRoots(opts)
	require.False(t, rootListContains(roots, os.TempDir()), "system temp dir must not be in allowlist: %v", roots)

	sibling, err := os.MkdirTemp("", "nuclei-shared-tmp-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sibling) })
	shared := filepath.Join(sibling, "other-user-file")
	require.NoError(t, os.WriteFile(shared, []byte("x"), 0o600))
	_, err = protocolstate.NormalizePath(opts, shared)
	require.ErrorIs(t, err, protocolstate.ErrPathDenied)

	inScan := filepath.Join(scanTemp, "scan-file")
	require.NoError(t, os.WriteFile(inScan, []byte("x"), 0o600))
	_, err = protocolstate.NormalizePath(opts, inScan)
	require.NoError(t, err)

	require.True(t, rootListContains(protocolstate.SandboxFileRoots(opts), os.TempDir()), "process sandbox must keep the system temp dir usable")

	protocolstate.SetTemporaryDirectory(t.Name(), "")
	require.False(t, rootListContains(protocolstate.AllowedFileRoots(opts), scanTemp), "cleared per-scan temp dir must leave the allowlist")
}

func TestAllowedFileRootsWithLFAIncludesCWD(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	cwd, err := os.Getwd()
	require.NoError(t, err)

	roots := protocolstate.AllowedFileRoots(&types.Options{
		ExecutionId:          t.Name(),
		AllowLocalFileAccess: true,
	})
	require.True(t, rootListContains(roots, cwd), "cwd must be in allowlist when -lfa is enabled")
}

func TestAllowedFileRootsWithAllowedPaths(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	extraDir := t.TempDir()
	roots := protocolstate.AllowedFileRoots(&types.Options{
		ExecutionId:          t.Name(),
		AllowLocalFileAccess: true,
		AllowedPaths:         goflags.StringSlice{extraDir},
	})
	require.True(t, rootListContains(roots, extraDir))
}

// The OS sandbox restricts the whole process, so it must keep nuclei's own
// CLI inputs and outputs reachable even though templates may not read them.
// Without this, `nuclei -l targets.txt` fails with permission denied.
func TestSandboxFileRootsCoversCLIPathsButAllowlistDoesNot(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	workDir := t.TempDir()
	targets := filepath.Join(workDir, "targets.txt")
	require.NoError(t, os.WriteFile(targets, []byte("scanme.sh\n"), 0o600))

	outputDir := t.TempDir()
	opts := &types.Options{
		ExecutionId:     t.Name(),
		TargetsFilePath: targets,
		Output:          filepath.Join(outputDir, "results.txt"),
	}

	roPaths := protocolstate.SandboxReadOnlyPaths(opts)
	require.True(t, rootListContains(roPaths, targets), "targets file must be sandbox-readable: %v", roPaths)
	require.False(t, rootListContains(protocolstate.SandboxFileRoots(opts), workDir), "targets parent dir must not be writable: %v", protocolstate.SandboxFileRoots(opts))

	ownedRoots := protocolstate.SandboxOwnedFileRoots(opts)
	require.True(t, rootListContains(ownedRoots, outputDir), "output dir must be sandbox-reachable even before the file exists: %v", ownedRoots)

	// the template-facing allowlist stays narrow
	allowlist := protocolstate.AllowedFileRoots(opts)
	require.False(t, rootListContains(allowlist, workDir), "templates must not gain access to the targets dir: %v", allowlist)
}

// Template updates write templates.json under the state dir, so the sandbox
// must cover it while templates themselves stay locked out of it.
func TestSandboxFileRootsCoversStateAndCacheDirs(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	opts := &types.Options{ExecutionId: t.Name()}
	roots := protocolstate.SandboxOwnedFileRoots(opts)
	allowlist := protocolstate.AllowedFileRoots(opts)

	for _, dir := range []string{config.DefaultConfig.GetConfigDir(), config.DefaultConfig.GetStateDir(), config.DefaultConfig.GetCacheDir()} {
		require.NotEmpty(t, dir)
		require.True(t, rootListContains(roots, dir), "sandbox must own %s: %v", dir, roots)
		require.False(t, rootListContains(allowlist, dir), "templates must not reach %s: %v", dir, allowlist)
	}
}

// The config dir holds the template signing private key, so a template must
// not read it even when -lfa is enabled and a parent directory is allowed.
func TestNormalizePathDeniesSigningKeysDir(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	keyPath := filepath.Join(config.DefaultConfig.GetKeysDir(), "nuclei-user-private-key.pem")
	_, err := protocolstate.NormalizePath(&types.Options{ExecutionId: t.Name()}, keyPath)
	require.ErrorIs(t, err, protocolstate.ErrPathDenied)

	configDir := config.DefaultConfig.GetConfigDir()
	require.NotEmpty(t, configDir)
	_, err = protocolstate.NormalizePath(&types.Options{
		ExecutionId:          t.Name(),
		AllowLocalFileAccess: true,
		AllowedPaths:         goflags.StringSlice{filepath.Dir(configDir)},
	}, keyPath)
	require.ErrorIs(t, err, protocolstate.ErrPathDenied)
}

// A missing -t path must never be treated as an owned root. Creating it would
// leave an empty directory that template resolution then prefers over the real
// templates dir, which silently loads zero templates.
func TestSandboxOwnedRootsExcludeTemplateInputPaths(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	opts := &types.Options{
		ExecutionId: t.Name(),
		Templates:   goflags.StringSlice{"http/cves/"},
	}

	owned := protocolstate.SandboxOwnedFileRoots(opts)
	for _, root := range owned {
		require.NotContains(t, root, filepath.Join("http", "cves"), "template input path must not be an owned root: %v", owned)
	}
}

func TestSandboxOwnedRootsCoverBrowserProfileOnlyForHeadless(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	configDir, err := os.UserConfigDir()
	require.NoError(t, err)
	profiles := []string{
		filepath.Join(configDir, "chromium"),
		filepath.Join(configDir, "google-chrome"),
		filepath.Join(configDir, "google-chrome-for-testing"),
		filepath.Join(configDir, "google-chrome-for-testing-headless"),
	}

	// Chrome uses these profile dirs for its crash-report database and fallback
	// profile even when -user-data-dir is set.
	headless := protocolstate.SandboxOwnedFileRoots(&types.Options{ExecutionId: t.Name(), Headless: true})
	for _, profile := range profiles {
		require.Contains(t, headless, profile, "headless runs must own the browser profile dir: %v", headless)
	}

	plain := protocolstate.SandboxOwnedFileRoots(&types.Options{ExecutionId: t.Name()})
	for _, profile := range profiles {
		require.NotContains(t, plain, profile, "non-headless runs must not create a browser profile dir: %v", plain)
	}
}

func TestSandboxRootsCoverCLIInputsAndOutputs(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	rcDir := t.TempDir()
	sfDir := t.TempDir()
	uploadDir := t.TempDir()
	resumeDir := t.TempDir()
	tlogDir := t.TempDir()
	elogDir := t.TempDir()
	csvDir := t.TempDir()
	pdfDir := t.TempDir()
	projDir := t.TempDir()

	rcFile := filepath.Join(rcDir, "report.yaml")
	sfFile := filepath.Join(sfDir, "secrets.yaml")
	uploadFile := filepath.Join(uploadDir, "scan.jsonl")
	opts := &types.Options{
		ExecutionId:     t.Name(),
		ReportingConfig: rcFile,
		SecretsFile:     goflags.StringSlice{sfFile},
		ScanUploadFile:  uploadFile,
		Resume:          filepath.Join(resumeDir, "resume.cfg"),
		TraceLogFile:    filepath.Join(tlogDir, "trace.log"),
		ErrorLogFile:    filepath.Join(elogDir, "error.log"),
		CSVExport:       filepath.Join(csvDir, "results.csv"),
		PDFExport:       filepath.Join(pdfDir, "results.pdf"),
		ProjectPath:     projDir,
	}

	roPaths := protocolstate.SandboxReadOnlyPaths(opts)
	for _, p := range []string{rcFile, sfFile, uploadFile} {
		require.True(t, rootListContains(roPaths, p), "input path %s must be sandbox read-only: %v", p, roPaths)
	}

	ownedRoots := protocolstate.SandboxOwnedFileRoots(opts)
	for _, dir := range []string{resumeDir, tlogDir, elogDir, csvDir, pdfDir, projDir} {
		require.True(t, rootListContains(ownedRoots, dir), "output dir %s must be sandbox-owned: %v", dir, ownedRoots)
	}
}

// -plan, -run-plan and -store-events write files, so their directories must be
// writable under landlock; -replay and the client cert/key/CA files are read.
func TestSandboxRootsCoverPlanReplayAndClientCertPaths(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	planDir := t.TempDir()
	runPlanDir := t.TempDir()
	eventsDir := t.TempDir()
	replayDir := t.TempDir()
	certDir := t.TempDir()

	replayFile := filepath.Join(replayDir, "replay.jsonl")
	certFile := filepath.Join(certDir, "cert.pem")
	keyFile := filepath.Join(certDir, "key.pem")
	caFile := filepath.Join(certDir, "ca.pem")
	opts := &types.Options{
		ExecutionId:    t.Name(),
		PlanFile:       filepath.Join(planDir, "plan.jsonl"),
		RunPlanFile:    filepath.Join(runPlanDir, "run.jsonl"),
		StoreEvents:    filepath.Join(eventsDir, "events.jsonl"),
		ReplayFile:     replayFile,
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
		ClientCAFile:   caFile,
	}

	ownedRoots := protocolstate.SandboxOwnedFileRoots(opts)
	for _, dir := range []string{planDir, runPlanDir, eventsDir} {
		require.True(t, rootListContains(ownedRoots, dir), "write dir %s must be sandbox-owned: %v", dir, ownedRoots)
	}

	roPaths := protocolstate.SandboxReadOnlyPaths(opts)
	for _, p := range []string{replayFile, certFile, keyFile, caFile} {
		require.True(t, rootListContains(roPaths, p), "read path %s must be sandbox read-only: %v", p, roPaths)
	}
}

func TestSandboxFileRootsIncludesWorkingDirectory(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	cwd, err := os.Getwd()
	require.NoError(t, err)

	roots := protocolstate.SandboxFileRoots(&types.Options{ExecutionId: t.Name()})
	require.True(t, rootListContains(roots, cwd), "cwd must be sandbox-reachable without -lfa: %v", roots)
}

func TestNormalizePathRejectsTraversalOutsideTemplates(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	opts := &types.Options{ExecutionId: t.Name(), AllowLocalFileAccess: false}
	_, err := protocolstate.NormalizePath(opts, "/etc/passwd")
	require.Error(t, err)
}

func TestNormalizePathAllowsFileInsideTemplatesViaRelativePath(t *testing.T) {
	templatesDir := t.TempDir()
	payload := filepath.Join(templatesDir, "helpers", "payload.txt")
	require.NoError(t, os.MkdirAll(filepath.Dir(payload), 0o700))
	require.NoError(t, os.WriteFile(payload, []byte("secret"), 0o600))
	restoreTemplatesDir(t, templatesDir)

	opts := &types.Options{ExecutionId: t.Name(), AllowLocalFileAccess: false}
	got, err := protocolstate.NormalizePath(opts, "helpers/payload.txt")
	require.NoError(t, err)
	require.Contains(t, got, "payload.txt")
}

func TestNormalizePathLFADoesNotBypassAbsoluteOutsideRoots(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	opts := &types.Options{
		ExecutionId:          t.Name(),
		AllowLocalFileAccess: true,
	}
	_, err := protocolstate.NormalizePath(opts, "/etc/passwd")
	require.Error(t, err)
}

func TestNormalizePathAllowedPathsGrantAccessWithLFA(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	grantedDir := t.TempDir()
	secretPath := filepath.Join(grantedDir, "secret.txt")
	require.NoError(t, os.WriteFile(secretPath, []byte("x"), 0o600))

	opts := &types.Options{
		ExecutionId:          t.Name(),
		AllowLocalFileAccess: true,
		AllowedPaths:         goflags.StringSlice{grantedDir},
	}
	got, err := protocolstate.NormalizePath(opts, secretPath)
	require.NoError(t, err)
	require.Equal(t, secretPath, got)
}

func rootListContains(roots []string, target string) bool {
	cleanTarget, err := filepath.EvalSymlinks(filepath.Clean(target))
	if err != nil {
		cleanTarget = filepath.Clean(target)
	}
	for _, root := range roots {
		cleanRoot, err := filepath.EvalSymlinks(filepath.Clean(root))
		if err != nil {
			cleanRoot = filepath.Clean(root)
		}
		if cleanRoot == cleanTarget {
			return true
		}
	}
	return false
}

// -lfa helper reads go through the same roots as javascript file APIs: a file
// under cwd is readable, a file outside every root is not.
func TestLFAHelperLoadUsesAllowedRoots(t *testing.T) {
	templatesDir := t.TempDir()
	restoreTemplatesDir(t, templatesDir)

	cwd := t.TempDir()
	t.Chdir(cwd)
	inside := filepath.Join(cwd, "payloads.txt")
	require.NoError(t, os.WriteFile(inside, []byte("ok"), 0o600))

	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(outside, []byte("secret"), 0o600))

	opts := &types.Options{ExecutionId: t.Name(), AllowLocalFileAccess: true}
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

	rc, err := opts.LoadHelperFile("payloads.txt", filepath.Join(templatesDir, "t.yaml"), nil)
	require.NoError(t, err, "a helper under cwd must load with -lfa")
	_ = rc.Close()

	_, err = opts.LoadHelperFile(outside, filepath.Join(templatesDir, "t.yaml"), nil)
	require.Error(t, err, "a helper outside the allowed roots must be denied even with -lfa")
}
