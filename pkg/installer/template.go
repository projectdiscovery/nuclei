package installer

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/glamour"
	"github.com/google/go-github/v92/github"
	"github.com/olekukonko/tablewriter"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/external/customtemplates"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	stringsutil "github.com/projectdiscovery/utils/strings"
	updateutils "github.com/projectdiscovery/utils/update"
)

const (
	checkSumFilePerm              = 0644
	templateOutputTemporaryPrefix = ".nuclei-write-"
)

var (
	HideProgressBar        = true
	HideUpdateChangesTable = false
	HideReleaseNotes       = true
)

// TemplateUpdateResults contains the results of template update
type templateUpdateResults struct {
	additions     []string
	deletions     []string
	modifications []string
	totalCount    int
}

// String returns markdown table of template update results
func (t *templateUpdateResults) String() string {
	var buff bytes.Buffer
	data := [][]string{
		{
			strconv.Itoa(t.totalCount),
			strconv.Itoa(len(t.additions)),
			strconv.Itoa(len(t.modifications)),
			strconv.Itoa(len(t.deletions)),
		},
	}
	table := tablewriter.NewWriter(&buff)
	table.Header([]string{"Total", "Added", "Modified", "Removed"})
	for _, v := range data {
		_ = table.Append(v)
	}
	_ = table.Render()
	defer func() {
		_ = table.Close()
	}()
	return buff.String()
}

// TemplateManager is a manager for templates.
// It downloads / updates / installs templates.
type TemplateManager struct {
	CustomTemplates        *customtemplates.CustomTemplatesManager // optional if given tries to download custom templates
	DisablePublicTemplates bool                                    // if true,
	// public templates are not downloaded from the GitHub nuclei-templates repository

	// Channel is the nuclei-templates update channel, TemplatesChannelStable
	// (default) or TemplatesChannelLatest
	Channel string

	// fetchLatestRelease overrides where the official release comes from; nil
	// means GitHub
	fetchLatestRelease func() (templateRelease, error)
}

// latestRelease returns the official templates to install for the configured
// channel.
func (t *TemplateManager) latestRelease() (templateRelease, error) {
	if t.fetchLatestRelease != nil {
		return t.fetchLatestRelease()
	}
	if t.Channel == TemplatesChannelLatest {
		return latestGitHubTemplateHead()
	}
	return latestGitHubTemplateRelease()
}

// FreshInstallIfNotExists installs templates if they are not already installed
// if templates directory already exists, it does nothing
func (t *TemplateManager) FreshInstallIfNotExists() error {
	if fileutil.FolderExists(config.DefaultConfig.GetTemplateDir()) {
		return nil
	}

	gologger.Info().Msgf("nuclei-templates are not installed, installing...")
	if err := t.installTemplatesAt(config.DefaultConfig.GetTemplateDir()); err != nil {
		return errkit.Wrapf(err, "failed to install templates at %s", config.DefaultConfig.GetTemplateDir())
	}

	if t.CustomTemplates != nil {
		t.CustomTemplates.Download(context.TODO())
	}

	return nil
}

// UpdateIfOutdated updates templates if they are outdated
func (t *TemplateManager) UpdateIfOutdated() error {
	return withTemplatesUpdateLock(config.DefaultConfig.GetTemplateDir(), t.updateIfOutdatedLocked)
}

// updateIfOutdatedLocked installs or updates the templates when they are
// outdated. It must be called while holding the templates update lock.
func (t *TemplateManager) updateIfOutdatedLocked() error {
	// if the templates folder does not exist, it's a fresh installation and do not update
	if !fileutil.FolderExists(config.DefaultConfig.GetTemplateDir()) {
		return t.FreshInstallIfNotExists()
	}

	if err := recoverTemplateOwnership(config.DefaultConfig.GetTemplateDir()); err != nil {
		return errkit.Wrapf(err, "failed to recover template ownership at %s", config.DefaultConfig.GetTemplateDir())
	}

	// the version in memory predates the lock; a process that held it before
	// this one may have already installed the latest release
	if err := config.DefaultConfig.ReloadTemplateVersion(); err != nil {
		gologger.Debug().Msgf("Could not reload templates version, using the one loaded at startup: %s", err)
	}

	if t.Channel == TemplatesChannelLatest {
		needsUpdate, err := t.latestCommitNeedsUpdate()
		if err != nil {
			return err
		}
		if needsUpdate {
			return t.updateTemplatesAt(config.DefaultConfig.GetTemplateDir())
		}
		return nil
	}

	needsUpdate := config.DefaultConfig.NeedsTemplateUpdate()

	// NOTE(dwisiswant0): if PDTM API data is not available
	// (LatestNucleiTemplatesVersion is empty) but we have a current template
	// version, so we MUST verify against GitHub directly.
	if !needsUpdate {
		latestVersion := config.DefaultConfig.GetLatestNucleiTemplatesVersion()
		currentVersion := config.DefaultConfig.GetTemplateVersion()
		if latestVersion == "" && currentVersion != "" {
			release, err := t.latestRelease()
			if err == nil {
				releaseVersion := release.Version()
				if config.IsOutdatedVersion(currentVersion, releaseVersion) {
					needsUpdate = true
					gologger.Debug().Msgf("PDTM API unavailable, verified update needed via GitHub API: %s -> %s", currentVersion, releaseVersion)
				}
			}
		}
	}

	if needsUpdate {
		return t.updateTemplatesAt(config.DefaultConfig.GetTemplateDir())
	}
	return nil
}

// latestCommitNeedsUpdate returns true if the head of the nuclei-templates
// default branch differs from the installed templates. The version check only
// knows about releases, so it can't tell when the head moves.
func (t *TemplateManager) latestCommitNeedsUpdate() (bool, error) {
	if t.DisablePublicTemplates || !config.DefaultConfig.CanCheckForUpdates() {
		return false, nil
	}

	release, err := t.latestRelease()
	if err != nil {
		return false, errkit.Wrap(err, "failed to get latest nuclei-templates commit")
	}

	return release.Version() != config.DefaultConfig.TemplateVersion, nil
}

// installTemplatesAt installs templates at given directory
func (t *TemplateManager) installTemplatesAt(dir string) error {
	if !fileutil.FolderExists(dir) {
		if err := fileutil.CreateFolder(dir); err != nil {
			return errkit.Wrapf(err, "failed to create directory at %s", dir)
		}
	}

	if t.DisablePublicTemplates {
		gologger.Info().Msgf("Skipping installation of public nuclei-templates")
		return nil
	}

	if err := recoverTemplateOwnership(dir); err != nil {
		return errkit.Wrapf(err, "failed to recover template ownership at %s", dir)
	}

	release, err := t.latestRelease()
	if err != nil {
		return errkit.Wrapf(err, "failed to install templates at %s", dir)
	}

	// write templates to disk
	writtenOutputs, writeErr := t.writeTemplatesToDisk(release, dir)
	if _, finalizeErr := t.finalizeTemplateWrite(config.DefaultConfig, writtenOutputs, release.Version(), writeErr); finalizeErr != nil {
		return errkit.Wrapf(finalizeErr, "failed to finalize template installation at %s", dir)
	}

	gologger.Info().Msgf("Successfully installed nuclei-templates at %s", dir)

	return nil
}

type templateArchiveFetcher func(version string) (*bytes.Reader, error)

// commitTemplateVersion persists the new templates version. SetTemplatesVersion
// leaves the in-memory version untouched when the persist fails, so no
// rollback is needed here.
func commitTemplateVersion(cfg *config.Config, version string) error {
	return cfg.SetTemplatesVersion(version)
}

func (t *TemplateManager) finalizeTemplateRelease(cfg *config.Config, writtenOutputs map[string]string, version string) (map[string]string, error) {
	dir := cfg.GetTemplateDir()

	var finalizationErr error

	if err := reconcileTemplateOwnership(dir, writtenOutputs); err != nil {
		finalizationErr = errors.Join(finalizationErr, fmt.Errorf("reconcile template ownership: %w", err))
	}

	checksums, err := t.regenerateTemplateMetadata(cfg)
	if err != nil {
		finalizationErr = errors.Join(finalizationErr, fmt.Errorf("regenerate template metadata: %w", err))
	}

	if finalizationErr != nil {
		return nil, finalizationErr
	}

	if err := commitTemplateVersion(cfg, version); err != nil {
		return nil, errkit.Wrap(err, "failed to update templates version")
	}

	return checksums, nil
}

func (t *TemplateManager) finalizeTemplateWrite(cfg *config.Config, writtenOutputs map[string]string, version string, writeErr error) (map[string]string, error) {
	if writeErr != nil {
		if ownershipErr := recordPartialTemplateOwnership(cfg.GetTemplateDir(), writtenOutputs); ownershipErr != nil {
			writeErr = errors.Join(writeErr, fmt.Errorf("record ownership for partially written templates: %w", ownershipErr))
		}

		return nil, writeErr
	}

	return t.finalizeTemplateRelease(cfg, writtenOutputs, version)
}

// bootstrapTemplateOwnership builds the ownership manifest from the archive of
// the installed version when it is missing, so an update can tell official
// templates apart from local ones.
func (t *TemplateManager) bootstrapTemplateOwnership(dir, version string, fetchArchive templateArchiveFetcher) error {
	if _, err := loadTemplateOwnership(dir); err == nil {
		return nil
	} else if errors.Is(err, errTemplateOwnershipInvalid) {
		quarantines, recoveryErr := listTemplateOwnershipQuarantines(dir)
		if recoveryErr != nil {
			return errors.Join(err, recoveryErr)
		}

		restoreStates, recoveryErr := listTemplateOwnershipRestoreStates(dir)
		if recoveryErr != nil {
			return errors.Join(err, recoveryErr)
		}

		if len(quarantines) > 0 || len(restoreStates) > 0 {
			return err
		}

		gologger.Verbose().Msgf("Replacing invalid template ownership metadata without retiring prior templates: %s", err)

		return nil
	} else if !errors.Is(err, errTemplateOwnershipMissing) {
		return err
	}

	version = strings.TrimSpace(version)
	if version == "" {
		return nil
	}

	archive, err := fetchArchive(templateVersionRef(version))
	if err != nil {
		gologger.Verbose().Msgf("Continuing template update without prior ownership for %q: %s", version, err)
		return nil
	}

	if err := t.bootstrapTemplateOwnershipFromArchive(dir, archive); err != nil {
		if errors.Is(err, errTemplateOwnershipArchiveInvalid) {
			gologger.Verbose().Msgf("Continuing template update without prior ownership for %q: %s", version, err)
			return nil
		}

		return fmt.Errorf("build ownership from prior template release %q: %w", version, err)
	}

	return nil
}

// fetchTemplateArchive downloads the nuclei-templates zipball at ref, a release
// tag or a commit.
func fetchTemplateArchive(ref string) (*bytes.Reader, error) {
	ctx := context.Background()
	client, err := newGitHubClient()
	if err != nil {
		return nil, err
	}
	archiveURL, _, err := client.Repositories.GetArchiveLink(
		ctx,
		updateutils.Organization,
		config.OfficialNucleiTemplatesRepoName,
		github.Zipball,
		&github.RepositoryContentGetOptions{Ref: ref},
		1, // Follow one repository rename, as the previous client did.
	)
	if err != nil {
		return nil, fmt.Errorf("resolve nuclei-templates %q archive: %w", ref, err)
	}
	// the archive is public, so it is downloaded without the token the github
	// client sends to every host
	httpClient := &http.Client{
		Timeout:       updateutils.DownloadUpdateTimeout,
		CheckRedirect: checkTemplateArchiveRedirect,
	}
	return downloadTemplateArchive(ctx, ref, archiveURL, httpClient)
}

var maxTemplateArchiveSize int64 = 512 << 20 // 512 MiB

func checkTemplateArchiveRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("refusing non-https archive redirect to %q", req.URL.Scheme)
	}
	return nil
}

func downloadTemplateArchive(ctx context.Context, ref string, archiveURL *url.URL, httpClient *http.Client) (*bytes.Reader, error) {
	if archiveURL == nil || !strings.EqualFold(archiveURL.Scheme, "https") {
		return nil, fmt.Errorf("resolve nuclei-templates %q archive: unexpected archive url %q", ref, archiveURL)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, archiveURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("create nuclei-templates %q archive request: %w", ref, err)
	}

	response, err := httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("download nuclei-templates %q: %w", ref, err)
	}
	defer func() {
		_ = response.Body.Close()
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download nuclei-templates %q: unexpected HTTP status %s", ref, response.Status)
	}

	contents, err := io.ReadAll(io.LimitReader(response.Body, maxTemplateArchiveSize+1))
	if err != nil {
		return nil, fmt.Errorf("read nuclei-templates %q archive: %w", ref, err)
	}
	if int64(len(contents)) > maxTemplateArchiveSize {
		return nil, fmt.Errorf("download nuclei-templates %q: archive exceeded maximum size of %d bytes", ref, maxTemplateArchiveSize)
	}

	return bytes.NewReader(contents), nil
}

func (t *TemplateManager) bootstrapTemplateOwnershipFromArchive(dir string, archive *bytes.Reader) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("get absolute templates directory: %w", err)
	}

	manifest := &templateOwnershipManifest{
		Version: templateOwnershipVersion,
		Files:   make(map[string]string),
	}

	callback := func(uri string, fileInfo fs.FileInfo, reader io.Reader) error {
		if fileInfo.IsDir() {
			return nil
		}

		_, writePath := t.getTemplateOutputLocation(absDir, uri, fileInfo)
		if writePath == "" {
			return nil
		}

		if !config.IsTemplate(writePath) {
			return nil
		}

		relativePath, err := filepath.Rel(absDir, writePath)
		if err != nil {
			return fmt.Errorf("make prior template path %q relative to %q: %w", writePath, absDir, err)
		}

		relativePath = filepath.ToSlash(relativePath)
		if !config.IsTemplate(relativePath) {
			return nil
		}

		if err := validateTemplateOwnershipPath(relativePath); err != nil {
			return err
		}

		contents, err := io.ReadAll(reader)
		if err != nil {
			return fmt.Errorf("read prior template %q: %w", uri, err)
		}

		manifest.Files[relativePath] = templateDigest(contents)
		return nil
	}

	if err := updateutils.UnpackAssetWithCallback(updateutils.Zip, archive, callback); err != nil {
		return fmt.Errorf("%w: unpack prior template release: %v", errTemplateOwnershipArchiveInvalid, err)
	}

	return writeTemplateOwnership(absDir, manifest)
}

// updateTemplatesAt updates templates at given directory
func (t *TemplateManager) updateTemplatesAt(dir string) error {
	if t.DisablePublicTemplates {
		gologger.Info().Msgf("Skipping update of public nuclei-templates")

		return nil
	}

	if err := t.bootstrapTemplateOwnership(dir, config.DefaultConfig.TemplateVersion, fetchTemplateArchive); err != nil {
		return errkit.Wrapf(err, "failed to migrate template ownership at %s", dir)
	}

	// firstly, read checksums from .checksum file these are used to generate stats
	oldchecksums, err := t.getChecksumFromDir(dir)
	if err != nil {
		// if something went wrong, overwrite all files
		oldchecksums = make(map[string]string)
	}

	release, err := t.latestRelease()
	if err != nil {
		return errkit.Wrapf(err, "failed to install templates at %s", dir)
	}

	latestVersion := release.Version()
	currentVersion := config.DefaultConfig.TemplateVersion

	// versions on the latest channel only differ in build metadata, which
	// version comparison ignores
	if t.Channel == TemplatesChannelLatest || config.IsOutdatedVersion(currentVersion, latestVersion) {
		gologger.Info().Msgf("Your current nuclei-templates %s are outdated. Latest is %s\n", currentVersion, latestVersion)
	} else {
		gologger.Debug().Msgf("Updating nuclei-templates from %s to %s (forced update)\n", currentVersion, latestVersion)
	}

	// write templates to disk
	writtenOutputs, writeErr := t.writeTemplatesToDisk(release, dir)
	newchecksums, finalizeErr := t.finalizeTemplateWrite(config.DefaultConfig, writtenOutputs, latestVersion, writeErr)
	if finalizeErr != nil {
		return errkit.Wrapf(finalizeErr, "failed to finalize template update at %s", dir)
	}

	// summarize all changes
	results := t.summarizeChanges(oldchecksums, newchecksums)

	// print summary
	if results.totalCount > 0 {
		gologger.Info().Msgf("Successfully updated nuclei-templates (%v) to %s. GoodLuck!", latestVersion, dir)
		if !HideUpdateChangesTable {
			// print summary table
			gologger.Print().Msgf("\nNuclei Templates %s Changelog\n", latestVersion)
			gologger.Print().Msg(results.String())
		}
	} else {
		gologger.Info().Msgf("Successfully updated nuclei-templates (%v) to %s. GoodLuck!", latestVersion, dir)
	}

	return nil
}

// summarizeChanges summarizes changes between old and new checksums
func (t *TemplateManager) summarizeChanges(old, new map[string]string) *templateUpdateResults {
	results := &templateUpdateResults{}
	for k, v := range new {
		if oldv, ok := old[k]; ok {
			if oldv != v {
				results.modifications = append(results.modifications, k)
			}
		} else {
			results.additions = append(results.additions, k)
		}
	}

	for k := range old {
		if _, ok := new[k]; !ok {
			results.deletions = append(results.deletions, k)
		}
	}

	results.totalCount = len(results.additions) + len(results.deletions) + len(results.modifications)

	return results
}

// getTemplateOutputLocation returns the safe root and absolute output path for an archive entry.
// An empty output path means the entry should be skipped.
func (t *TemplateManager) getTemplateOutputLocation(templateDir, uri string, f fs.FileInfo) (string, string) {
	// overwrite .nuclei-ignore every time nuclei-templates are downloaded
	if f.Name() == config.NucleiIgnoreFileName {
		return config.DefaultConfig.GetTemplateDir(), config.DefaultConfig.GetActiveIgnoreFilePath()
	}

	// skip all meta files
	if !strings.EqualFold(f.Name(), config.NewTemplateAdditionsFileName) {
		if strings.TrimSpace(f.Name()) == "" || strings.HasPrefix(f.Name(), ".") || strings.EqualFold(f.Name(), "README.md") {
			return "", ""
		}
	}

	// get root or leftmost directory name from path
	// this is in format `projectdiscovery-nuclei-templates-commithash`

	index := strings.Index(uri, "/")
	if index == -1 {
		// zip files does not have directory at all , in this case log error but continue
		gologger.Warning().Msgf("failed to get directory name from uri: %s", uri)
		// Even in this fallback path the entry name comes from a downloaded
		// archive, so we must still verify it cannot escape templateDir.
		// On Windows in particular, an entry named "..\\foo" has no slash but
		// is a parent reference that filepath.Join+Clean will happily resolve
		// to outside the configured templates directory.
		fallbackPath := filepath.Clean(filepath.Join(templateDir, uri))
		if !filepathutil.IsPathWithinDirectory(fallbackPath, templateDir) {
			return "", ""
		}
		return templateDir, fallbackPath
	}
	// separator is also included in rootDir
	rootDirectory := uri[:index+1]
	relPath := strings.TrimPrefix(uri, rootDirectory)

	// if it is a github meta directory skip it
	if stringsutil.HasPrefixAny(relPath, ".github", ".git") {
		return "", ""
	}

	newPath := filepath.Clean(filepath.Join(templateDir, relPath))

	if !filepathutil.IsPathWithinDirectory(newPath, templateDir) || !filepathutil.IsPathWithinDirectory(filepath.Dir(newPath), templateDir) {
		// we don't allow LFI
		return "", ""
	}

	if filepath.Clean(newPath) == filepath.Clean(templateDir) {
		// skip writing the folder itself since it already exists
		return "", ""
	}

	return templateDir, newPath
}

func isActiveIgnoreFilePath(writePath string) bool {
	return filepath.Clean(writePath) == filepath.Clean(config.DefaultConfig.GetActiveIgnoreFilePath())
}

// writeTemplatesToDisk writes release outputs to disk and returns their digests.
// The returned map includes every successfully written output; ownership
// reconciliation filters it to official template paths.
func (t *TemplateManager) writeTemplatesToDisk(release templateRelease, dir string) (map[string]string, error) {
	writtenOutputs := make(map[string]string)
	touchedDirectories := make(map[string]struct{})

	writer, err := newTemplateOutputWriter(dir)
	if err != nil {
		return writtenOutputs, err
	}
	defer func() { _ = writer.Close() }()

	callbackFunc := func(uri string, f fs.FileInfo, r io.Reader) error {
		if f.IsDir() {
			return nil
		}

		// every output is under dir except the ignore file, which the writer
		// routes to the config directory itself
		_, writePath := t.getTemplateOutputLocation(dir, uri, f)
		if writePath == "" {
			// skip writing file
			return nil
		}

		bin, err := io.ReadAll(r)
		if err != nil {
			// if error occurs, iteration also stops
			return errkit.Wrapf(err, "failed to read file %s", uri)
		}

		outputResult, outputErr := writer.write(writePath, bin, f.Mode())
		for _, directory := range outputResult.touchedDirectories {
			touchedDirectories[directory] = struct{}{}
		}

		if outputErr != nil {
			return errkit.Wrapf(outputErr, "failed to write file %s", uri)
		}

		writtenOutputs[writePath] = templateDigest(bin)

		return nil
	}

	var writeErr error

	if err := release.DownloadSource(!HideProgressBar, callbackFunc); err != nil {
		writeErr = errkit.Wrap(err, "failed to download templates")
	}

	if err := syncTemplateOutputDirectories(touchedDirectories, syncTemplateOwnershipDirectory); err != nil {
		writeErr = errors.Join(writeErr, errkit.Wrap(err, "failed to sync template output directories"))
	}

	if writeErr != nil {
		return writtenOutputs, writeErr
	}

	if !HideReleaseNotes {
		output := release.Changelog()
		// adjust colors for both dark / light terminal themes
		r, err := glamour.NewTermRenderer(glamour.WithAutoStyle())
		if err != nil {
			gologger.Error().Msgf("markdown rendering not supported: %v", err)
		}

		if rendered, err := r.Render(output); err == nil {
			output = rendered
		} else {
			gologger.Error().Msg(err.Error())
		}

		gologger.Print().Msgf("\n%v\n\n", output)
	}

	return writtenOutputs, nil
}

func syncTemplateOutputDirectories(directories map[string]struct{}, syncDirectory func(*os.Root, string) error) error {
	var syncErrors error

	for directory := range directories {
		root, err := os.OpenRoot(directory)
		if err != nil {
			syncErrors = errors.Join(syncErrors, fmt.Errorf("open output directory %q: %w", directory, err))
			continue
		}

		syncErr := syncDirectory(root, ".")
		closeErr := root.Close()
		if syncErr != nil {
			syncErrors = errors.Join(syncErrors, fmt.Errorf("sync output directory %q: %w", directory, syncErr))
		}
		if closeErr != nil {
			syncErrors = errors.Join(syncErrors, fmt.Errorf("close output directory %q: %w", directory, closeErr))
		}
	}

	return syncErrors
}

// templateOutputWriteResult records filesystem state that must be finalized
// even when the associated write returns an error.
type templateOutputWriteResult struct {
	touchedDirectories []string
}

// templateOutputWriter writes the outputs of one release under rootDir. A
// release has thousands of files in a few hundred directories, and on windows
// every operation inside an os.Root reopens each path component, so the root
// is opened once and each directory is created once rather than per file.
type templateOutputWriter struct {
	rootDir            string
	root               *os.Root
	createdDirectories map[string]struct{}
}

func newTemplateOutputWriter(rootDir string) (*templateOutputWriter, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open output root %q: %w", rootDir, err)
	}
	return &templateOutputWriter{rootDir: rootDir, root: root, createdDirectories: make(map[string]struct{})}, nil
}

func (w *templateOutputWriter) Close() error {
	return w.root.Close()
}

// writeTemplateOutput writes a single output; installs write through one
// templateOutputWriter instead.
func writeTemplateOutput(rootDir, writePath string, contents []byte, mode fs.FileMode) (templateOutputWriteResult, error) {
	if isActiveIgnoreFilePath(writePath) {
		return writeActiveIgnoreFile(writePath, contents)
	}
	writer, err := newTemplateOutputWriter(rootDir)
	if err != nil {
		return templateOutputWriteResult{}, err
	}
	defer func() { _ = writer.Close() }()
	return writer.write(writePath, contents, mode)
}

func writeActiveIgnoreFile(writePath string, contents []byte) (templateOutputWriteResult, error) {
	if err := config.DefaultConfig.WriteActiveIgnoreFile(contents); err != nil {
		return templateOutputWriteResult{}, err
	}
	return templateOutputWriteResult{touchedDirectories: []string{filepath.Dir(writePath)}}, nil
}

func (w *templateOutputWriter) write(writePath string, contents []byte, mode fs.FileMode) (templateOutputWriteResult, error) {
	if isActiveIgnoreFilePath(writePath) {
		return writeActiveIgnoreFile(writePath, contents)
	}

	var result templateOutputWriteResult
	rootDir, root := w.rootDir, w.root

	relativePath, err := filepath.Rel(rootDir, writePath)
	if err != nil {
		return result, err
	}

	if relativePath == ".." || strings.HasPrefix(relativePath, ".."+string(os.PathSeparator)) || filepath.IsAbs(relativePath) {
		return result, fmt.Errorf("output path %q escapes root %q", writePath, rootDir)
	}

	parent := filepath.Dir(relativePath)
	if _, created := w.createdDirectories[parent]; !created && parent != "." {
		parentsToSync, err := createTemplateDirectories(root, parent)
		for _, parentToSync := range parentsToSync {
			result.touchedDirectories = append(result.touchedDirectories, filepath.Clean(filepath.Join(rootDir, parentToSync)))
		}
		if err != nil {
			return result, fmt.Errorf("create output parent %q: %w", parent, err)
		}
		w.createdDirectories[parent] = struct{}{}
	}
	result.touchedDirectories = append(result.touchedDirectories, filepath.Dir(writePath))

	randomSuffix := make([]byte, 16)
	if _, err := rand.Read(randomSuffix); err != nil {
		return result, fmt.Errorf("generate temporary output name: %w", err)
	}

	temporaryPath := filepath.Join(parent, fmt.Sprintf("%s%x", templateOutputTemporaryPrefix, randomSuffix))
	temporaryMode := mode.Perm()
	preserveMode := false

	if info, err := root.Lstat(relativePath); err == nil && info.Mode().IsRegular() {
		temporaryMode = 0o600
		mode = info.Mode()
		preserveMode = true
	} else if err != nil && !os.IsNotExist(err) {
		return result, fmt.Errorf("inspect existing output %q: %w", relativePath, err)
	}

	temporary, err := root.OpenFile(temporaryPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, temporaryMode)
	if err != nil {
		return result, fmt.Errorf("create temporary output %q: %w", temporaryPath, err)
	}

	renamed := false
	defer func() {
		_ = temporary.Close()
		if !renamed {
			_ = root.Remove(temporaryPath)
		}
	}()

	if _, err := temporary.Write(contents); err != nil {
		return result, fmt.Errorf("write temporary output %q: %w", temporaryPath, err)
	}

	if preserveMode {
		if err := temporary.Chmod(mode.Perm()); err != nil {
			return result, fmt.Errorf("preserve output mode %q: %w", temporaryPath, err)
		}
	}

	// A release contains thousands of files, so syncing every temporary file
	// makes installation latency scale with storage flush latency. Closing and
	// renaming keeps replacement atomic; touched directories are synced once
	// after extraction and before ownership or version finalization.
	if err := temporary.Close(); err != nil {
		return result, fmt.Errorf("close temporary output %q: %w", temporaryPath, err)
	}

	if err := root.Rename(temporaryPath, relativePath); err != nil {
		return result, fmt.Errorf("replace output %q: %w", relativePath, err)
	}
	renamed = true

	return result, nil
}

// regenerateTemplateMetadata rebuilds the index and checksums from the finalized on-disk tree.
func (t *TemplateManager) regenerateTemplateMetadata(cfg *config.Config) (map[string]string, error) {
	dir := cfg.GetTemplateDir()

	// Purge empty directories before rebuilding metadata.
	PurgeEmptyDirectories(dir)

	// Ensure the templates directory exists if the finalized tree is empty.
	if !fileutil.FolderExists(dir) {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, errkit.Wrapf(err, "failed to recreate templates directory %s after purge", dir)
		}
	}

	// Remove old index file and regenerate it from current templates on disk
	indexFilePath := cfg.GetTemplateIndexFilePath()
	if err := os.Remove(indexFilePath); err != nil && !os.IsNotExist(err) {
		return nil, errkit.Wrapf(err, "failed to remove old index file %s", indexFilePath)
	}

	// Force regeneration by ensuring the file doesn't exist (handles Windows file handle issues)
	// GetNucleiTemplatesIndex will scan the directory if the file doesn't exist
	index, err := config.GetNucleiTemplatesIndex()
	if err != nil {
		return nil, errkit.Wrap(err, "failed to regenerate nuclei templates index")
	}

	// Filter out any entries that don't actually exist on disk (Windows file deletion timing issues)
	filteredIndex := make(map[string]string)
	for id, path := range index {
		if fileutil.FileExists(path) {
			filteredIndex[id] = path
		}
	}

	if err = cfg.WriteTemplatesIndex(filteredIndex); err != nil {
		return nil, errkit.Wrap(err, "failed to write regenerated nuclei templates index")
	}

	checksumMap, err := t.calculateChecksumMap(dir)
	if err != nil {
		return nil, errkit.Wrap(err, "failed to regenerate checksum map")
	}

	if err := writeChecksumMap(cfg, checksumMap); err != nil {
		return nil, errkit.Wrap(err, "failed to write regenerated checksum file")
	}

	return checksumMap, nil
}

// getChecksumFromDir returns a map containing checksums (md5 hash) of all yaml files (with .yaml extension)
// if .checksum file does not exist, checksums are calculated and returned
func (t *TemplateManager) getChecksumFromDir(dir string) (map[string]string, error) {
	checksumFilePath := config.DefaultConfig.GetChecksumFilePath()
	if fileutil.FileExists(checksumFilePath) {
		checksums, err := os.ReadFile(checksumFilePath)
		if err == nil {
			allChecksums := make(map[string]string)
			checksumStr := string(checksums)
			trimmed := strings.TrimSpace(checksumStr)
			if trimmed == "" {
				return t.calculateChecksumMap(dir)
			}
			// A quote means the writer wrote CSV, and a file cut inside a quoted
			// path can still end with a ';', so this is decided before the
			// trailing semicolon says anything. Anything a quoted file cannot
			// parse is recomputed rather than read as legacy content.
			if strings.Contains(checksumStr, "\"") {
				reader := csv.NewReader(strings.NewReader(checksumStr))
				reader.FieldsPerRecord = 2
				records, err := reader.ReadAll()
				if err != nil {
					return t.calculateChecksumMap(dir)
				}
				for _, record := range records {
					if !isLowerHex(record[1], 32) {
						return t.calculateChecksumMap(dir)
					}
					allChecksums[record[0]] = record[1]
				}
				return allChecksums, nil
			}
			// Unquoted content may still be CSV, written for a path that holds
			// only a ';', so it is tried as CSV unless the final ';' marks it as
			// a legacy file. A file that lost its final ';' may have had its last
			// record cut short, so only complete records are kept; content with no
			// separator at all is a single cut record.
			truncated := !strings.HasSuffix(trimmed, ";")
			if truncated {
				reader := csv.NewReader(strings.NewReader(checksumStr))
				reader.FieldsPerRecord = 2
				records, err := reader.ReadAll()
				if err == nil {
					for _, record := range records {
						if !isLowerHex(record[1], 32) {
							return t.calculateChecksumMap(dir)
						}
						allChecksums[record[0]] = record[1]
					}
					return allChecksums, nil
				}
				if !strings.Contains(checksumStr, ";") {
					return t.calculateChecksumMap(dir)
				}
			}
			for v := range strings.SplitSeq(checksumStr, ";") {
				v = strings.TrimSpace(v)
				// Paths may contain commas, so the last comma separates the
				// path from the md5.
				if v == "" {
					continue
				}
				idx := strings.LastIndex(v, ",")
				// A record with no comma, or with a hash that runs into a
				// newline, is a CSV file cut inside a path rather than legacy
				// content, so the whole file is recomputed.
				if idx < 0 || strings.ContainsAny(v[idx+1:], "\r\n") {
					return t.calculateChecksumMap(dir)
				}
				// A record whose hash is cut short is a truncated write, not
				// legacy content, and the rest of the file cannot be trusted.
				if truncated && !isLowerHex(v[idx+1:], 32) {
					return t.calculateChecksumMap(dir)
				}

				allChecksums[v[:idx]] = v[idx+1:]
			}

			if len(allChecksums) > 0 {
				return allChecksums, nil
			}
		}
	}

	return t.calculateChecksumMap(dir)
}

// writeChecksumFileInDir creates checksums of all YAML files in dir and writes
// them to the configured checksum file.
func (t *TemplateManager) writeChecksumFileInDir(dir string) error {
	checksumMap, err := t.calculateChecksumMap(dir)
	if err != nil {
		return err
	}

	return writeChecksumMap(config.DefaultConfig, checksumMap)
}

func writeChecksumMap(cfg *config.Config, checksumMap map[string]string) error {
	var buff bytes.Buffer

	// The legacy format holds a comma in a path, because the last comma is the
	// one before the hash, and it holds a CRLF, which a quoted CSV field would
	// turn into a single newline. Only a semicolon or a quote needs CSV.
	useCSV := false
	for k := range checksumMap {
		if strings.ContainsAny(k, ";\"") {
			useCSV = true
			break
		}
	}
	if useCSV {
		writer := csv.NewWriter(&buff)
		for k, v := range checksumMap {
			if err := writer.Write([]string{k, v}); err != nil {
				return err
			}
		}
		writer.Flush()
		if err := writer.Error(); err != nil {
			return err
		}
	} else {
		for k, v := range checksumMap {
			buff.WriteString(k)
			buff.WriteString(",")
			buff.WriteString(v)
			buff.WriteString(";")
		}
	}

	return os.WriteFile(cfg.GetChecksumFilePath(), buff.Bytes(), checkSumFilePerm)
}

func isTemplateOutputTemporary(name string) bool {
	suffix, found := strings.CutPrefix(name, templateOutputTemporaryPrefix)
	if !found {
		return false
	}
	if isLowerHex(suffix, 32) {
		return true
	}
	pathDigest, token, found := strings.Cut(suffix, "-")
	return found && isLowerHex(pathDigest, 32) && isLowerHex(token, 32)
}

// getChecksumMap returns a map containing checksums (md5 hash) of all yaml files (with .yaml extension)
func (t *TemplateManager) calculateChecksumMap(dir string) (map[string]string, error) {
	// getchecksumMap walks given directory `dir` and returns a map containing
	// checksums (md5 hash) of all yaml files (with .yaml extension) and the
	// format is map[filePath]checksum
	checksumMap := map[string]string{}

	getChecksum := func(filepath string) (string, error) {
		// return md5 hash of the file
		bin, err := os.ReadFile(filepath)
		if err != nil {
			return "", err
		}

		return fmt.Sprintf("%x", md5.Sum(bin)), nil
	}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if !d.IsDir() && isTemplateOutputTemporary(filepath.Base(path)) {
			return nil
		}

		if filepath.Dir(path) == filepath.Clean(dir) {
			name := filepath.Base(path)
			if name == templateOwnershipFileName || strings.HasPrefix(name, templateOwnershipTemporaryPrefix) || strings.HasPrefix(name, templateOwnershipRetiredPrefix) || strings.HasPrefix(name, templateOwnershipRestorePrefix) {
				return nil
			}
		}

		// skip checksums of custom templates i.e github and s3
		if filepathutil.IsPathWithinAnyDirectory(path, config.DefaultConfig.GetAllCustomTemplateDirs()...) {
			return nil
		}

		// current implementations calculates checksums of all files (including .yaml,.txt,.md,.json etc)
		if !d.IsDir() {
			// Reading a named pipe or a device blocks until the other end is
			// opened, and this walk runs while an update is in progress.
			info, statErr := os.Stat(path)
			if statErr != nil {
				return statErr
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			checksum, err := getChecksum(path)
			if err != nil {
				return err
			}

			checksumMap[path] = checksum
		}

		return nil
	})

	return checksumMap, errkit.Wrap(err, "failed to calculate checksums of templates")
}
