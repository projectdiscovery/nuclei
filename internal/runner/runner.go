package runner

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/internal/pdcp"
	"github.com/projectdiscovery/nuclei/v3/internal/server"
	"github.com/projectdiscovery/nuclei/v3/internal/server/proxy"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/frequency"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/installer"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/parser"
	outputstats "github.com/projectdiscovery/nuclei/v3/pkg/output/stats"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan/events"
	tmplexecutils "github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	uncoverlib "github.com/projectdiscovery/uncover"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/projectdiscovery/utils/env"
	fileutil "github.com/projectdiscovery/utils/file"
	permissionutil "github.com/projectdiscovery/utils/permission"
	pprofutil "github.com/projectdiscovery/utils/pprof"
	updateutils "github.com/projectdiscovery/utils/update"

	"github.com/logrusorgru/aurora/v4"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/ratelimit"

	"github.com/projectdiscovery/nuclei/v3/internal/colorizer"
	"github.com/projectdiscovery/nuclei/v3/internal/httpapi"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	scanplan "github.com/projectdiscovery/nuclei/v3/pkg/core/plan"
	"github.com/projectdiscovery/nuclei/v3/pkg/core/techfilter"
	"github.com/projectdiscovery/nuclei/v3/pkg/external/customtemplates"
	fuzzStats "github.com/projectdiscovery/nuclei/v3/pkg/fuzz/stats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	parsers "github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	llmclient "github.com/projectdiscovery/nuclei/v3/pkg/operators/common/llm"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/projectfile"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/automaticscan"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/globalmatchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/honeypotdetector"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/uncover"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/excludematchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	httpProtocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/catchall"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httprespcache"
	"github.com/projectdiscovery/nuclei/v3/pkg/replay"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/retryablehttp-go"
	ptrutil "github.com/projectdiscovery/utils/ptr"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

var (
	// HideAutoSaveMsg is a global variable to hide the auto-save message
	HideAutoSaveMsg = false
	// EnableCloudUpload is global variable to enable cloud upload
	EnableCloudUpload = false
)

// Runner is a client for running the enumeration process.
type Runner struct {
	output             output.Writer
	interactsh         interactsh.IClient
	options            *types.Options
	projectFile        *projectfile.ProjectFile
	catalog            catalog.Catalog
	progress           progress.Progress
	colorizer          *aurora.Aurora
	issuesClient       reporting.Client
	browser            *engine.Browser
	rateLimiter        *ratelimit.Limiter
	hostErrors         hosterrorscache.CacheInterface
	resumeCfg          *types.ResumeCfg
	pprofServer        *pprofutil.PprofServer
	pdcpUploadErrMsg   string
	inputProvider      provider.InputProvider
	fuzzFrequencyCache *frequency.Tracker
	httpStats          *outputstats.Tracker
	Logger             *gologger.Logger

	honeypotDetector *honeypotdetector.Detector

	//general purpose temporary directory
	tmpDir          string
	parser          parser.Parser
	httpApiEndpoint *httpapi.Server
	fuzzStats       *fuzzStats.Tracker
	dastServer      *server.DASTServer
	llmClient       llmclient.Client

	// resumeInputsDigest identifies the ordered input list of this run. The
	// resume positions are indexes into the list the checkpoint was written for,
	// so this is what tells whether a loaded checkpoint still describes it. It
	// is taken once the list is final, because the provider still changes after
	// New.
	resumeInputsDigest string
	// resumeCfgLoaded records that New loaded an existing checkpoint, whose
	// positions and digest must stay together until the final list is known.
	resumeCfgLoaded bool
	// resumeInputsDigestMu guards the digest and changes to the input provider:
	// preflight replaces it, -uncover adds to it, and Close closes it while an
	// interrupt may save the checkpoint from another goroutine.
	resumeInputsDigestMu sync.Mutex
}

// projectInteractshDomains returns the interactsh domains the project file
// strips from requests before hashing them: -iserver, or the feed domain in
// feed mode, where interaction URLs are built under -interactsh-domain.
func projectInteractshDomains(options *types.Options) string {
	if options.InteractshDomain != "" {
		return options.InteractshDomain
	}
	return options.InteractshURL
}

// New creates a new client for running the enumeration process.
func New(options *types.Options) (*Runner, error) {
	runner := &Runner{
		options: options,
		Logger:  options.Logger,
	}

	if err := config.DefaultConfig.InitializationError(); err != nil && !options.HealthCheck {
		return nil, fmt.Errorf("initialize nuclei configuration: %w", err)
	}

	llmClient, err := configureLLM(options)
	if err != nil {
		return nil, fmt.Errorf("configure llm: %w", err)
	}
	runner.llmClient = llmClient

	if options.HealthCheck {
		runner.Logger.Print().Msgf("%s\n", DoHealthCheck(options))
		os.Exit(0)
	}

	if options.Verbose || options.VerboseVerbose {
		LogDirectoryInfo(runner.Logger)
	}

	//  Version check by default
	if config.DefaultConfig.CanCheckForUpdates() {
		// -plan sends no request it can avoid, so it skips the version and
		// update checks; it still installs templates on a fresh setup, which
		// would otherwise plan nothing
		checkUpdates := options.PlanFile == ""
		var latestIgnoreHash string
		if checkUpdates {
			var versionCheckErr error
			latestIgnoreHash, versionCheckErr = installer.NucleiVersionCheck()
			if versionCheckErr != nil {
				if options.Verbose || options.Debug {
					runner.Logger.Error().Msgf("nuclei version check failed got: %s\n", versionCheckErr)
				}
			}
		}

		// check for custom template updates and update if available
		ctm, err := customtemplates.NewCustomTemplatesManager(options)
		if err != nil {
			runner.Logger.Error().Label("custom-templates").Msgf("Failed to create custom templates manager: %s\n", err)
		}

		// Check for template updates and update if available.
		// If the custom templates manager is not nil, we will install custom templates if there is a fresh installation
		tm := &installer.TemplateManager{
			CustomTemplates:        ctm,
			DisablePublicTemplates: options.PublicTemplateDisableDownload,
			Channel:                options.UpdateTemplatesChannel,
		}
		templatesVersion := config.DefaultConfig.GetTemplateVersion()
		if err := tm.FreshInstallIfNotExists(); err != nil {
			runner.Logger.Warning().Msgf("Failed to install nuclei templates: %s\n", err)
		}
		if checkUpdates {
			if err := tm.UpdateIfOutdated(); err != nil {
				runner.Logger.Warning().Msgf("Failed to update nuclei templates: %s\n", err)
			}
		}

		if checkUpdates && config.DefaultConfig.IgnoreFileNeedsUpdate(latestIgnoreHash) {
			if err := installer.UpdateIgnoreFile(); err != nil {
				runner.Logger.Warning().Msgf("Failed to update .nuclei-ignore file: %s\n", err)
			}
		}

		if checkUpdates && options.UpdateTemplates {
			// we automatically check for updates unless explicitly disabled
			// this print statement is only to inform the user that there are no updates
			noUpdates := !config.DefaultConfig.NeedsTemplateUpdate()
			if tm.Channel == installer.TemplatesChannelLatest {
				// the latest channel updates without a new release
				noUpdates = config.DefaultConfig.GetTemplateVersion() == templatesVersion
			}
			if noUpdates {
				runner.Logger.Info().Msgf("No new updates found for nuclei templates")
			}

			// manually trigger update of custom templates
			if ctm != nil {
				ctm.Update(context.TODO())
			}
		}
	}

	if op, ok := options.Parser.(*templates.Parser); ok {
		// Enable passing in an existing parser instance
		// This uses a type assertion to avoid an import loop
		runner.parser = op
	} else {
		parser := templates.NewParser()
		if options.Validate {
			parser.ShouldValidate = true
		}

		// TODO: refactor to pass options reference globally without cycles
		parser.NoStrictSyntax = options.NoStrictSyntax
		runner.parser = parser
	}

	yaml.StrictSyntax = !options.NoStrictSyntax
	yaml.AllowLocalFileAccess = options.AllowLocalFileAccess

	if options.Headless {
		if engine.MustDisableSandbox() {
			runner.Logger.Warning().Msgf("The current platform and privileged user will run the browser without sandbox\n")
		}

		browser, err := engine.New(options)
		if err != nil {
			return nil, err
		}

		runner.browser = browser
	}

	runner.catalog = disk.NewCatalog(config.DefaultConfig.TemplatesDirectory)

	var httpclient *retryablehttp.Client
	if options.ProxyInternal && (options.AliveHttpProxy != "" || options.AliveSocksProxy != "") {
		var err error

		httpclient, err = httpclientpool.Get(options, &httpclientpool.Configuration{}, "")
		if err != nil {
			return nil, err
		}
	}

	if err := reporting.CreateConfigIfNotExists(); err != nil {
		return nil, err
	}

	reportingOptions, err := createReportingOptions(options)
	if err != nil {
		return nil, err
	}

	if reportingOptions != nil && httpclient != nil {
		reportingOptions.HttpClient = httpclient
	}

	if reportingOptions != nil {
		client, err := reporting.New(reportingOptions, options.ReportingDB, false)
		if err != nil {
			return nil, errors.Wrap(err, "could not create issue reporting client")
		}

		runner.issuesClient = client
	}

	// output coloring
	useColor := !options.NoColor
	runner.colorizer = aurora.New(aurora.WithColors(useColor))
	templates.Colorizer = runner.colorizer
	templates.SeverityColorizer = colorizer.New(runner.colorizer)

	if options.EnablePprof {
		runner.pprofServer = pprofutil.NewPprofServer()
		runner.pprofServer.Start()
	}

	if options.HttpApiEndpoint != "" {
		apiServer := httpapi.New(options.HttpApiEndpoint, options)
		runner.Logger.Info().Msgf("Listening api endpoint on: %s", options.HttpApiEndpoint)
		runner.httpApiEndpoint = apiServer
		go func() {
			if err := apiServer.Start(); err != nil {
				runner.Logger.Error().Msgf("Failed to start API server: %s", err)
			}
		}()
	}

	if (len(options.Templates) == 0 || !options.NewTemplates || (options.TargetsFilePath == "" && !options.Stdin && len(options.Targets) == 0)) && options.UpdateTemplates {
		os.Exit(0)
	}

	tmpDir, err := os.MkdirTemp("", "nuclei-tmp-*")
	if err != nil {
		return nil, errors.Wrap(err, "could not create temporary directory")
	}
	runner.tmpDir = tmpDir

	// Cleanup tmpDir only if initialization fails
	// On successful initialization, Close() method will handle cleanup
	cleanupOnError := true
	defer func() {
		if cleanupOnError && runner.tmpDir != "" {
			_ = os.RemoveAll(runner.tmpDir)
		}
	}()

	// Initialize honeypot detector (opt-in) so results can be suppressed.
	var hpDetector *honeypotdetector.Detector
	if options.HoneypotDetection {
		hpDetector = honeypotdetector.New(options.HoneypotThreshold)
	}

	// create the input provider and load the inputs
	inputProvider, err := provider.NewInputProvider(provider.InputOptions{Options: options, TempDir: runner.tmpDir})
	if err != nil {
		return nil, errors.Wrap(err, "could not create input provider")
	}
	runner.setInputProvider(inputProvider)
	// The digest of the list is not taken here: -uncover adds hosts to this
	// provider and preflight replaces it with a filtered view, so the list is
	// not final until the scan starts. See applyInputsDigest.

	// Create the output file if asked
	outputWriter, err := output.NewStandardWriter(options)
	if err != nil {
		return nil, errors.Wrap(err, "could not create output file")
	}

	if hpDetector != nil {
		outputWriter.SetHoneypotDetector(hpDetector)
		runner.honeypotDetector = hpDetector
	}

	// setup a proxy writer to automatically upload results to PDCP
	runner.output = runner.setupPDCPUpload(outputWriter)
	if options.HTTPStats {
		runner.httpStats = outputstats.NewTracker()
		runner.output = output.NewMultiWriter(runner.output, output.NewTrackerWriter(runner.httpStats))
	}

	if options.JSONL && options.EnableProgressBar {
		options.StatsJSON = true
	}

	if options.StatsJSON {
		options.EnableProgressBar = true
	}

	// Creates the progress tracking object
	var progressErr error
	statsInterval := options.StatsInterval
	runner.progress, progressErr = progress.NewStatsTicker(statsInterval, options.EnableProgressBar, options.StatsJSON, false, options.MetricsPort)
	if progressErr != nil {
		return nil, progressErr
	}

	// create project file if requested or load the existing one
	if options.Project {
		var projectFileErr error
		runner.projectFile, projectFileErr = projectfile.New(&projectfile.Options{Path: options.ProjectPath, Cleanup: utils.IsBlank(options.ProjectPath), InteractshURL: projectInteractshDomains(options)})
		if projectFileErr != nil {
			return nil, projectFileErr
		}
	}

	// create the resume configuration structure
	resumeCfg := types.NewResumeCfg()
	if runner.options.ShouldLoadResume() {
		runner.Logger.Info().Msg("Resuming from save checkpoint")
		file, err := os.ReadFile(runner.options.Resume)
		if err != nil {
			return nil, err
		}

		err = json.Unmarshal(file, &resumeCfg)
		if err != nil {
			return nil, err
		}

		// The positions in the file are indexes into the list it was written
		// for, and this run's list is not known yet: -uncover and preflight
		// change the provider before the scan starts. The checkpoint is checked
		// against the final list in applyInputsDigest.
		resumeCfg.Compile()
		runner.resumeCfgLoaded = true
	}

	runner.resumeCfg = resumeCfg

	if options.DASTReport || options.DASTServer || options.DASTProxy {
		var err error
		runner.fuzzStats, err = fuzzStats.NewTracker()
		if err != nil {
			return nil, errors.Wrap(err, "could not create fuzz stats db")
		}

		if !options.DASTServer && !options.DASTProxy {
			dastServer, err := server.NewStatsServer(runner.fuzzStats)
			if err != nil {
				return nil, errors.Wrap(err, "could not create dast server")
			}

			runner.dastServer = dastServer
		}
	}

	if runner.fuzzStats != nil {
		outputWriter.JSONLogRequestHook = func(request *output.JSONLogRequest) {
			if request.Error == "none" || request.Error == "" {
				return
			}

			runner.fuzzStats.RecordErrorEvent(fuzzStats.ErrorEvent{
				TemplateID: request.Template,
				URL:        request.Input,
				Error:      request.Error,
			})
		}
	}

	opts := interactsh.DefaultOptions(runner.output, runner.issuesClient, runner.progress)
	opts.Logger = runner.Logger
	opts.Debug = runner.options.Debug
	opts.NoColor = runner.options.NoColor
	if options.InteractshURL != "" {
		opts.ServerURL = options.InteractshURL
	}
	opts.Authorization = options.InteractshToken
	opts.FeedPath = options.InteractshFeed
	opts.CorrelationID = options.InteractshCorrelationID
	opts.Domain = options.InteractshDomain
	opts.CacheSize = options.InteractionsCacheSize
	opts.Eviction = time.Duration(options.InteractionsEviction) * time.Second
	opts.CooldownPeriod = time.Duration(options.InteractionsCoolDownPeriod) * time.Second
	opts.PollDuration = time.Duration(options.InteractionsPollDuration) * time.Second
	opts.NoInteractsh = runner.options.NoInteractsh
	opts.StopAtFirstMatch = runner.options.StopAtFirstMatch
	opts.Debug = runner.options.Debug
	opts.DebugRequest = runner.options.DebugRequests
	opts.DebugResponse = runner.options.DebugResponse
	if httpclient != nil {
		opts.HTTPClient = httpclient
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = newInteractshHTTPClient(options)
	}

	interactshClient, err := interactsh.New(opts)
	if err != nil {
		// In feed mode the user explicitly asked for OOB testing, so stop instead
		// of scanning without an interactsh client and skipping every OOB template.
		if opts.FeedPath != "" {
			return nil, errors.Wrap(err, "could not create interactsh client")
		}
		runner.Logger.Error().Msgf("Could not create interactsh client: %s", err)
	} else {
		runner.interactsh = interactshClient
	}

	if options.RateLimitMinute > 0 {
		runner.Logger.Warning().Msg("rate limit per minute is deprecated - use rate-limit-duration")
		options.RateLimit = options.RateLimitMinute
		options.RateLimitDuration = time.Minute
	}

	if options.RateLimit > 0 && options.RateLimitDuration == 0 {
		options.RateLimitDuration = time.Second
	}

	// If per-host rate limiting is enabled, make global rate limiter unlimited
	if options.PerHostRateLimit {
		runner.rateLimiter = utils.GetRateLimiter(context.Background(), 0, 0)
	} else {
		runner.rateLimiter = utils.GetRateLimiter(context.Background(), options.RateLimit, options.RateLimitDuration)
	}
	if runner.httpApiEndpoint != nil {
		runner.httpApiEndpoint.SetRateLimiter(runner.rateLimiter)
	}

	// Initialization successful, disable cleanup on error
	cleanupOnError = false

	return runner, nil
}

// runStandardEnumeration runs standard enumeration
func (r *Runner) runStandardEnumeration(executerOpts *protocols.ExecutorOptions, store *loader.Store, engine *core.Engine) (*atomic.Bool, error) {
	if r.options.AutomaticScan {
		return r.executeSmartWorkflowInput(executerOpts, store, engine)
	}
	if r.options.AutoTech {
		return r.executeWithDetectedTech(executerOpts, store, engine)
	}

	return r.executeTemplatesInput(store, engine)
}

// setInputProvider replaces the input provider under the lock that guards its
// digest, so an interrupt hashing the current list sees one complete provider.
func (r *Runner) setInputProvider(inputProvider provider.InputProvider) {
	r.resumeInputsDigestMu.Lock()
	r.inputProvider = inputProvider
	r.resumeInputsDigestMu.Unlock()
}

// setInputWithExclusions adds one input under the digest lock, so an interrupt
// hashing the list does not run while the provider is being written.
func (r *Runner) setInputWithExclusions(executionId, value string) {
	r.resumeInputsDigestMu.Lock()
	defer r.resumeInputsDigestMu.Unlock()

	if r.inputProvider != nil {
		_ = r.inputProvider.SetWithExclusions(executionId, value)
	}
}

// Close releases all the resources and cleans up
func (r *Runner) Close() {
	if r.dastServer != nil {
		r.dastServer.Close()
	}
	if r.httpStats != nil {
		r.httpStats.DisplayTopStats(r.options.NoColor)
	}
	if newConns, reusedConns := httpclientpool.GetConnectionStats(); newConns+reusedConns > 0 {
		total := newConns + reusedConns
		ratio := float64(reusedConns) / float64(total) * 100
		gologger.Info().Msgf("HTTP connections: %d total, %d new, %d reused (%.1f%%)", total, newConns, reusedConns, ratio)

		// Per-host breakdown is opt-in (verbose) since large scans touch many hosts.
		if r.options.Verbose {
			perHost := httpclientpool.GetPerHostConnectionStats()
			sort.Slice(perHost, func(i, j int) bool {
				return (perHost[i].New + perHost[i].Reused) > (perHost[j].New + perHost[j].Reused)
			})
			const maxPerHostLines = 20
			for i, s := range perHost {
				if i >= maxPerHostLines {
					gologger.Info().Msgf("HTTP connections: ... and %d more host(s)", len(perHost)-maxPerHostLines)
					break
				}
				hostTotal := s.New + s.Reused
				hostRatio := float64(s.Reused) / float64(hostTotal) * 100
				gologger.Info().Msgf("HTTP connections [%s]: %d total, %d new, %d reused (%.1f%%)", s.Host, hostTotal, s.New, s.Reused, hostRatio)
			}
		}
	}
	// dump hosterrors cache
	if r.hostErrors != nil {
		r.hostErrors.Close()
	}
	if r.output != nil {
		r.output.Close()
	}

	if r.honeypotDetector != nil {
		r.Logger.Print().Msgf("%s\n", r.honeypotDetector.Summary())
	}
	if r.issuesClient != nil {
		r.issuesClient.Close()
	}
	if r.projectFile != nil {
		r.projectFile.Close()
	}
	// A checkpoint is saved before Close, never after it: both callers in
	// cmd/nuclei check the runner is still open under shutdownMu, so the digest
	// a save needs is taken there. Close only closes the provider.
	r.resumeInputsDigestMu.Lock()
	if r.inputProvider != nil {
		r.inputProvider.Close()
	}
	r.resumeInputsDigestMu.Unlock()
	protocolinit.Close(r.options.ExecutionId)
	if r.pprofServer != nil {
		r.pprofServer.Stop()
	}
	if r.rateLimiter != nil {
		r.rateLimiter.Stop()
	}
	r.progress.Stop()
	if r.browser != nil {
		r.browser.Close()
	}
	if r.tmpDir != "" {
		_ = os.RemoveAll(r.tmpDir)
	}

	//this is no-op unless nuclei is built with stats build tag
	events.Close()
}

// setupPDCPUpload sets up the PDCP upload writer
// by creating a new writer and returning it
func (r *Runner) setupPDCPUpload(writer output.Writer) output.Writer {
	// if scanid is given implicitly consider that scan upload is enabled
	if r.options.ScanID != "" {
		r.options.EnableCloudUpload = true
	}
	if !r.options.EnableCloudUpload && !EnableCloudUpload {
		r.pdcpUploadErrMsg = "Scan results upload to cloud is disabled."
		return writer
	}
	h := &pdcpauth.PDCPCredHandler{}
	creds, err := h.GetCreds()
	if err != nil {
		if err != pdcpauth.ErrNoCreds && !HideAutoSaveMsg {
			r.Logger.Verbose().Msgf("Could not get credentials for cloud upload: %s\n", err)
		}
		r.pdcpUploadErrMsg = fmt.Sprintf("To view results on Cloud Dashboard, configure API key from %v", pdcpauth.DashBoardURL)
		return writer
	}
	uploadWriter, err := pdcp.NewUploadWriter(context.Background(), r.Logger, creds)
	if err != nil {
		r.pdcpUploadErrMsg = fmt.Sprintf("PDCP (%v) Auto-Save Failed: %s\n", pdcpauth.DashBoardURL, err)
		return writer
	}
	if r.options.ScanID != "" {
		// ignore and use empty scan id if invalid
		_ = uploadWriter.SetScanID(r.options.ScanID)
	}
	if r.options.ScanName != "" {
		uploadWriter.SetScanName(r.options.ScanName)
	}
	if r.options.TeamID != "" {
		uploadWriter.SetTeamID(r.options.TeamID)
	}
	return output.NewMultiWriter(writer, uploadWriter)
}

// logUnresolvedSummary prints how many requests were skipped because of
// unresolved variables. Nothing is printed when no request was skipped.
func (r *Runner) logUnresolvedSummary() {
	if counter, ok := r.progress.(progress.UnresolvedCounter); ok && counter.SkippedUnresolved() > 0 {
		skipped := counter.SkippedUnresolved()
		msg := fmt.Sprintf("Skipped %d request(s) or fuzz rule run(s) due to unresolved variables", skipped)
		if !r.options.LogUnresolved {
			msg += " (use -log-unresolved to see details)"
		}
		r.Logger.Info().Msg(msg)
	}
}

// RunEnumeration sets up the input layer for giving input nuclei.
// binary and runs the actual enumeration
func (r *Runner) RunEnumeration() error {
	// Reset connection-reuse counters so the summary logged on Close()
	// reflects only this run, not totals accumulated across multiple
	// in-process executions (e.g. SDK / embedded usage).
	httpclientpool.ResetConnectionStats()

	// If the user has asked for DAST server mode, run the live
	// DAST fuzzing server. -plan never reaches this with those flags set:
	// validation rejects the combination, and this check covers a caller
	// that skipped it.
	if r.options.DASTServer || r.options.DASTProxy {
		if err := validatePlanOptions(r.options); err != nil {
			return err
		}
		execurOpts := &server.NucleiExecutorOptions{
			Options:            r.options,
			Output:             r.output,
			Progress:           r.progress,
			Catalog:            r.catalog,
			IssuesClient:       r.issuesClient,
			RateLimiter:        r.rateLimiter,
			Interactsh:         r.interactsh,
			ProjectFile:        r.projectFile,
			Browser:            r.browser,
			Colorizer:          r.colorizer,
			Parser:             r.parser,
			TemporaryDirectory: r.tmpDir,
			FuzzStatsDB:        r.fuzzStats,
			Logger:             r.Logger,
		}
		serverOptions := &server.Options{
			Address:               r.options.DASTServerAddress,
			Templates:             r.options.Templates,
			OutputWriter:          r.output,
			Verbose:               r.options.Verbose,
			Token:                 r.options.DASTServerToken,
			InScope:               r.options.Scope,
			OutScope:              r.options.OutOfScope,
			NucleiExecutorOptions: execurOpts,
			EnableFuzzAPI:         r.options.DASTServer,
			ForwardProxy:          r.options.AliveHttpProxy,
		}
		if r.options.DASTProxy {
			username, password, err := proxy.ParseAuth(r.options.DASTProxyAuth)
			if err != nil {
				return err
			}
			serverOptions.ProxyAddress = r.options.DASTProxyAddress
			serverOptions.ProxyCADir = config.DefaultConfig.GetConfigDir()
			serverOptions.ProxyUsername = username
			serverOptions.ProxyPassword = password
		}

		dastServer, err := server.New(serverOptions)

		if err != nil {
			return err
		}

		r.dastServer = dastServer

		err = dastServer.Start()
		r.logUnresolvedSummary()
		return err
	}

	// If user asked for new templates to be executed, collect the list from the templates' directory.
	if r.options.NewTemplates {
		if arr := config.DefaultConfig.GetNewAdditions(); len(arr) > 0 {
			r.options.Templates = append(r.options.Templates, arr...)
		}
	}

	if len(r.options.NewTemplatesWithVersion) > 0 {
		if arr := installer.GetNewTemplatesInVersions(r.options.NewTemplatesWithVersion...); len(arr) > 0 {
			r.options.Templates = append(r.options.Templates, arr...)
		}
	}

	// Apply the active ignore policy only when templates can execute.
	if !r.options.Validate {
		if err := r.loadIgnoreFile(); err != nil {
			return err
		}
	}

	fuzzFreqCache := frequency.New(frequency.DefaultMaxTrackCount, r.options.FuzzParamFrequency)
	r.fuzzFrequencyCache = fuzzFreqCache

	// Create the executor options which will be used throughout the execution
	// stage by the nuclei engine modules.
	executorOpts := &protocols.ExecutorOptions{
		Output:              r.output,
		Options:             r.options,
		LLMClient:           r.llmClient,
		Progress:            r.progress,
		Catalog:             r.catalog,
		IssuesClient:        r.issuesClient,
		RateLimiter:         r.rateLimiter,
		RequestBodyBudget:   httpbody.NewBudget(int64(r.options.MaxRequestBodyInFlight)),
		Interactsh:          r.interactsh,
		ProjectFile:         r.projectFile,
		Browser:             r.browser,
		Colorizer:           r.colorizer,
		ResumeCfg:           r.resumeCfg,
		ExcludeMatchers:     excludematchers.New(r.options.ExcludeMatchers),
		InputHelper:         input.NewHelper(),
		TemporaryDirectory:  r.tmpDir,
		Parser:              r.parser,
		FuzzParamsFrequency: fuzzFreqCache,
		GlobalMatchers:      globalmatchers.New(),
		DoNotCache:          r.options.DoNotCacheTemplates,
		Logger:              r.Logger,
	}
	// Attach scan-scoped HTTP response cache only for opt-in -tf, and only
	// before templates compile so request executers share the same pointer.
	// Default scans leave this nil (no behavioral change).
	if r.options.UsesResponseCache() {
		executorOpts.HTTPResponseCache = httprespcache.New()
	}

	if config.DefaultConfig.IsDebugArgEnabled(config.DebugExportURLPattern) {
		// Go StdLib style experimental/debug feature switch
		executorOpts.ExportReqURLPattern = true
	}

	if len(r.options.SecretsFile) > 0 && !r.options.Validate {
		// Clone options so GetAuthTmplStore can modify them without affecting the original
		authOptions := r.options.Copy()
		authTmplStore, err := GetAuthTmplStore(authOptions, r.catalog, executorOpts)
		if err != nil {
			return errors.Wrap(err, "failed to load dynamic auth templates")
		}
		authOpts := &authprovider.AuthProviderOptions{SecretsFiles: r.options.SecretsFile}
		authOpts.LazyFetchSecret = GetLazyAuthFetchCallback(&AuthLazyFetchOptions{
			TemplateStore: authTmplStore,
			ExecOpts:      executorOpts,
		})
		// initialize auth provider
		provider, err := authprovider.NewAuthProvider(authOpts)
		if err != nil {
			return errors.Wrap(err, "could not create auth provider")
		}
		executorOpts.AuthProvider = provider
	}

	if r.options.ShouldUseHostError() {
		maxHostError := r.options.MaxHostError
		if r.options.TemplateThreads > maxHostError && !r.options.TemplateThreadsAuto {
			// Concurrency raises the threshold only when the user chose it. With
			// adaptive concurrency the endpoint limit caps in-flight requests, so
			// the automatic concurrency does not need a higher threshold.
			r.Logger.Warning().Msg("The concurrency value is higher than max-host-error")
			r.Logger.Info().Msgf("Adjusting max-host-error to the concurrency value: %d", r.options.TemplateThreads)

			maxHostError = r.options.TemplateThreads
		}

		cache := hosterrorscache.New(maxHostError, hosterrorscache.DefaultMaxHostsCount, r.options.TrackError)
		cache.SetVerbose(r.options.Verbose)

		r.hostErrors = cache
		executorOpts.HostErrorsCache = cache
	}

	executorOpts.AttachScanFeatures()

	if r.options.HostBackoff {
		executorOpts.HostBackoff = hostbackoff.New(hostbackoff.Config{Max: r.options.HostBackoffMax})
	}
	if r.options.AutoCalibrate {
		executorOpts.CatchAll = catchall.New(0)
	}

	executorEngine := core.New(r.options)
	executorEngine.SetExecuterOptions(executorOpts)

	workflowLoader, err := parsers.NewLoader(executorOpts)
	if err != nil {
		return errors.Wrap(err, "Could not create loader.")
	}
	executorOpts.WorkflowLoader = workflowLoader

	// If using input-file flags, only load http fuzzing based templates.
	loaderConfig := loader.NewConfig(r.options, r.catalog, executorOpts)

	profiles := r.targetProfiles()
	if profiles != nil {
		if r.options.AutomaticScan {
			return errors.New("per-target profiles cannot be combined with automatic scan")
		}
		loaderConfig.TargetFilter = profiles.LoadFilter()
	}
	if r.hasPinnedTargets() {
		if err := pinnedTargetConflict(r.options); err != nil {
			return err
		}
	}
	if (!strings.EqualFold(r.options.InputFileMode, "list") || r.options.DAST) && !r.options.OfflineHTTP {
		// if input type is not list (implicitly enable fuzzing), unless passive/offlinehttp
		r.options.DAST = true
	}
	store, err := loader.New(loaderConfig)
	if err != nil {
		return errors.Wrap(err, "Could not create loader.")
	}

	// list all templates or tags as specified by user.
	// This uses a separate parser to reduce time taken as
	// normally nuclei does a lot of compilation and stuff
	// for templates, which we don't want for these simp
	if r.options.TagList {
		tagsMap, err := store.LoadTemplateTags()
		if err != nil {
			return err
		}
		r.listAvailableTags(tagsMap)
		os.Exit(0)
	}

	if r.options.TemplateList || r.options.TemplateDisplay {
		if err := store.LoadTemplatesOnlyMetadata(); err != nil {
			return err
		}
		r.listAvailableStoreTemplates(store)
		os.Exit(0)
	}

	if r.options.Validate {
		if err := store.ValidateTemplates(); err != nil {
			return err
		}
		if stats.GetValue(templates.TemplateSyntaxErrorStats) == 0 && stats.GetValue(templates.TemplateSyntaxWarningStats) == 0 && stats.GetValue(templates.TemplateRuntimeWarningStats) == 0 {
			r.Logger.Info().Msgf("All templates validated successfully")
		} else {
			return errors.New("encountered errors while performing template validation")
		}
		return nil // exit
	}
	if err := store.Load(); err != nil {
		return err
	}
	// Each template is parsed once per scan, so the compiled cache only holds
	// pre-compilation snapshots that nothing reads after loading.
	if parser, ok := r.parser.(*templates.Parser); ok {
		parser.PurgeCompiled()
	}
	if profiles != nil {
		profiles.Prepare(slices.Concat(store.Templates(), store.Workflows()))
		executorOpts.TargetScope = profiles
	}
	// before uncover, preflight, auth prefetch and probing below, all of which
	// reach the network
	if r.options.PlanFile != "" {
		return r.writePlan(store, executorEngine)
	}
	if r.options.ReplayFile != "" {
		return r.replay(store)
	}
	if r.options.StoreEvents != "" {
		recorder, err := replay.NewRecorder(r.options.StoreEvents, slices.Concat(store.Templates(), store.Workflows()))
		if err != nil {
			return errors.Wrap(err, "could not create events file")
		}
		previous := eventcreator.SetRecord(recorder.Record)
		defer func() {
			eventcreator.SetRecord(previous)
			if err := recorder.Close(); err != nil {
				r.Logger.Error().Msgf("Could not write %s: %s", r.options.StoreEvents, err)
			}
		}()
	}
	if r.options.RunPlanFile != "" {
		run, err := openPlanRun(r.options.RunPlanFile)
		if err != nil {
			return errors.Wrap(err, "could not read plan")
		}
		r.Logger.Info().Msgf("Running %d plan entries from %s, %d already finished", len(run.entries), r.options.RunPlanFile, run.resumed)
		run.follow(planFollowInterval, func(err error) {
			r.Logger.Error().Msgf("Could not follow plan: %s", err)
		})
		executorEngine.SetPlanRun(run)
		defer r.finishPlanRun(run)
	}
	// TODO: remove below functions after v3 or update warning messages
	templates.PrintDeprecatedProtocolNameMsgIfApplicable(r.options.Silent, r.options.Verbose)

	// add the hosts from the metadata queries of loaded templates into input provider
	if r.options.Uncover && len(r.options.UncoverQuery) == 0 {
		uncoverOpts := &uncoverlib.Options{
			Limit:         r.options.UncoverLimit,
			MaxRetry:      r.options.Retries,
			Timeout:       r.options.Timeout,
			RateLimit:     uint(r.options.UncoverRateLimit),
			RateLimitUnit: time.Minute, // default unit is minute
		}
		ret := uncover.GetUncoverTargetsFromMetadata(context.TODO(), store.Templates(), r.options.UncoverField, uncoverOpts)
		for host := range ret {
			r.setInputWithExclusions(r.options.ExecutionId, host)
		}
	}

	// Preflight: resolve hosts + portscan for ports required by loaded templates, then filter inputs.
	// This reduces time spent on non-resolvable targets or targets with no relevant open ports.
	// Preflight is a best-effort optimization: on failure we log and continue with the full input set.
	if r.options.PreflightPortScan {
		if err := r.preflightResolveAndPortScan(store); err != nil {
			gologger.Warning().Msgf("preflight resolve/portscan failed, continuing without input filtering: %s", err)
		}
	}
	// The input list is final now: the hosts -uncover added and the targets
	// preflight kept are in it. A checkpoint that describes another list has its
	// positions dropped before the engine applies them.
	r.applyInputsDigest()

	// a new scan starts with no interactsh failures recorded: the count lives in
	// the process-wide stats store, and this scan's summary must report its own
	tmplexecutils.ResetInteractshUnavailable()

	// display execution info like version , templates used etc
	r.displayExecutionInfo(store)

	// prefetch secrets to ensure authentication completes before scanning starts
	if executorOpts.AuthProvider != nil {
		r.Logger.Info().Msgf("Pre-fetching secrets from authprovider[s]")
		if err := executorOpts.AuthProvider.PreFetchSecrets(); err != nil {
			return errors.Wrap(err, "could not pre-fetch secrets")
		}
	}

	// If not explicitly disabled, check if http based protocols
	// are used, and if inputs are non-http to pre-perform probing
	// of urls and storing them for execution.
	if !r.options.DisableHTTPProbe && loader.IsHTTPBasedProtocolUsed(store) && r.isInputNonHTTP() {
		inputHelpers, err := r.initializeTemplatesHTTPInput(int64(len(store.Templates()) + len(store.Workflows())))
		if err != nil {
			return errors.Wrap(err, "could not probe http input")
		}
		executorOpts.InputHelper.InputsHTTP = inputHelpers
		executorOpts.InputHelper.InputsHTTPProbed = r.inputProvider.InputType() != provider.MultiFormatInputProvider
		// Under strict-probe, skip web templates per-input for targets that
		// probed as non-HTTP (lossless), instead of falling back to raw URL.
		executorOpts.InputHelper.StrictProbe = r.strictProbeEnabled()
		if r.strictProbeEnabled() {
			r.Logger.Info().Msgf("Strict probe enabled: hosts without httpx confirmation are skipped for HTTP/headless templates")
		}
	} else if r.options.StrictProbe && r.options.DisableHTTPProbe {
		r.Logger.Warning().Msgf("strict-probe has no effect with -no-httpx (httpx probing is disabled)")
	}

	inputCount := int(r.inputProvider.Count())

	// initialize stats worker ( this is no-op unless nuclei is built with stats build tag)
	// during execution a directory with 2 files will be created in the current directory
	// config.json - containing below info
	// events.jsonl - containing all start and end times of all templates
	events.InitWithConfig(&events.ScanConfig{
		Name:                "nuclei-stats", // make this configurable
		TargetCount:         inputCount,
		TemplatesCount:      len(store.Templates()) + len(store.Workflows()),
		TemplateConcurrency: r.options.TemplateThreads,
		PayloadConcurrency:  r.options.PayloadConcurrency,
		JsConcurrency:       r.options.JsConcurrency,
		Retries:             r.options.Retries,
	}, "")

	if r.dastServer != nil {
		go func() {
			if err := r.dastServer.Start(); err != nil {
				r.Logger.Error().Msgf("could not start dast server: %v", err)
			}
		}()
	}

	now := time.Now()
	enumeration := false
	var results *atomic.Bool
	results, err = r.runStandardEnumeration(executorOpts, store, executorEngine)
	enumeration = true

	if !enumeration {
		return err
	}

	if executorOpts.FuzzStatsDB != nil {
		executorOpts.FuzzStatsDB.Close()
	}
	if r.interactsh != nil {
		matched := r.interactsh.Close()
		if matched {
			results.CompareAndSwap(false, true)
		}
	}
	if executorOpts.InputHelper != nil {
		_ = executorOpts.InputHelper.Close()
	}
	r.fuzzFrequencyCache.Close()

	r.progress.Stop()
	timeTaken := time.Since(now)

	r.logUnresolvedSummary()

	// Print pool/tracker stats if available (single dialers lookup, reads under lock)
	if dialers := protocolstate.GetDialersWithId(r.options.ExecutionId); dialers != nil {
		dialers.Lock()
		perHostRateLimitPool := dialers.PerHostRateLimitPool
		httpToHTTPSPortTracker := dialers.HTTPToHTTPSPortTracker
		dialers.Unlock()

		if pool, ok := perHostRateLimitPool.(interface{ PrintStats() }); ok {
			pool.PrintStats()
		}
		if pool, ok := perHostRateLimitPool.(interface{ PrintPerHostPPSStats() }); ok {
			pool.PrintPerHostPPSStats()
		}
		if tracker, ok := httpToHTTPSPortTracker.(interface{ PrintStats() }); ok {
			tracker.PrintStats()
		}
	}

	// A template that could not run for want of an interaction URL is counted
	// while the scan runs, so it is reported here rather than with the startup
	// statistics: "no results found" must not stand in for "did not run". The
	// cause goes with it, once, at the level the count below is printed at, so
	// -silent shows both lines or neither: the per-request warning is hidden at
	// the default verbosity.
	if cause := tmplexecutils.InteractshUnavailableCause(); cause != "" {
		gologger.Error().Label("WRN").Msgf("Could not get an interaction URL, so templates that need one cannot run: %s", cause)
	}
	stats.Display(templates.InteractshUnavailableStats)

	// todo: error propagation without canonical straight error check is required by cloud?
	// use safe dereferencing to avoid potential panics in case of previous unchecked errors
	if v := ptrutil.Safe(results); !v.Load() {
		r.Logger.Info().Msgf("Scan completed in %s. No results found.", shortDur(timeTaken))
	} else {
		matchCount := r.output.ResultCount()
		r.Logger.Info().Msgf("Scan completed in %s. %d matches found.", shortDur(timeTaken), matchCount)
	}

	// check if a passive scan was requested but no target was provided
	if r.options.OfflineHTTP && len(r.options.Targets) == 0 && r.options.TargetsFilePath == "" {
		return errors.Wrap(err, "missing required input (http response) to run passive templates")
	}

	return err
}

func (r *Runner) loadIgnoreFile() error {
	ignoreFile, err := config.ReadIgnoreFile()
	if errors.Is(err, os.ErrNotExist) {
		r.Logger.Warning().Msgf("Could not read active .nuclei-ignore file: %s; continuing without ignore exclusions", err)

		return nil
	}

	if err != nil {
		return err
	}

	r.options.ExcludeTags = append(r.options.ExcludeTags, ignoreFile.Tags...)
	r.options.ExcludedTemplates = append(r.options.ExcludedTemplates, ignoreFile.Files...)

	return nil
}

func shortDur(d time.Duration) string {
	if d < time.Minute {
		return d.String()
	}

	// Truncate to the nearest minute
	d = d.Truncate(time.Minute)
	s := d.String()

	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}

func (r *Runner) isInputNonHTTP() bool {
	var nonURLInput bool
	r.inputProvider.Iterate(func(value *contextargs.MetaInput) bool {
		if !strings.Contains(value.Input, "://") {
			nonURLInput = true
			return false
		}
		return true
	})
	return nonURLInput
}

func (r *Runner) executeSmartWorkflowInput(executorOpts *protocols.ExecutorOptions, store *loader.Store, engine *core.Engine) (*atomic.Bool, error) {
	r.progress.Init(r.inputProvider.Count(), 0, 0)

	service, err := automaticscan.New(automaticscan.Options{
		ExecuterOpts: executorOpts,
		Store:        store,
		Engine:       engine,
		Target:       r.inputProvider,
	})
	if err != nil {
		return nil, errors.Wrap(err, "could not create automatic scan service")
	}
	if err := service.Execute(context.Background()); err != nil {
		return nil, errors.Wrap(err, "could not execute automatic scan")
	}
	result := &atomic.Bool{}
	result.Store(service.Close())
	return result, nil
}

func (r *Runner) executeTemplatesInput(store *loader.Store, engine *core.Engine) (*atomic.Bool, error) {
	if r.options.VerboseVerbose {
		for _, template := range store.Templates() {
			r.verboseTemplate(template)
		}
		for _, template := range store.Workflows() {
			r.verboseTemplate(template)
		}
	}

	finalTemplates := []*templates.Template{}
	finalTemplates = append(finalTemplates, store.Templates()...)
	finalTemplates = append(finalTemplates, store.Workflows()...)

	if len(finalTemplates) == 0 {
		return nil, errors.New("no templates provided for scan")
	}

	if r.inputProvider == nil {
		return nil, errors.New("no input provider found")
	}

	return r.executeTemplatesWithScanPlan(engine, finalTemplates)
}

// executeTemplatesWithScanPlan chooses spray strategy and optionally attaches a
// reachability / tech filter, then runs a single Execute pass. Wall clock must
// match or beat baseline spray; probing is skipped when its cost would dominate.
func (r *Runner) executeTemplatesWithScanPlan(engine *core.Engine, finalTemplates []*templates.Template) (*atomic.Bool, error) {
	defer r.attachScanPlan(engine, finalTemplates)()
	results := engine.ExecuteScanWithOpts(context.Background(), finalTemplates, r.inputProvider, r.options.DisableClustering)
	return results, nil
}

// attachScanPlan applies the scan plan to engine for one scan. It returns a
// func that undoes the per-scan state once the scan is done.
func (r *Runner) attachScanPlan(engine *core.Engine, finalTemplates []*templates.Template) func() {
	var undo []func()
	cleanup := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	hostCount := int(r.inputProvider.Count())
	baselineReqs := estimateTemplateRequests(finalTemplates) * hostCount
	concreteNet, portsToProbe := countReachabilityStats(finalTemplates)
	techBound := techfilter.CountTechBound(finalTemplates)

	planIn := scanplan.Input{
		Hosts:                    hostCount,
		Templates:                len(finalTemplates),
		Requests:                 baselineReqs,
		BulkSize:                 r.options.BulkSize,
		Stream:                   r.options.Stream,
		StrictProbe:              r.strictProbeEnabled(),
		PortsToProbe:             portsToProbe,
		ConcreteNetworkTemplates: concreteNet,
		TechFilter:               r.options.TechFilter,
		TechBoundTemplates:       techBound,
	}
	p := scanplan.Decide(planIn)

	// Resolve -ss auto before Execute so the engine placeholder is unused.
	if stringsutil.EqualFoldAny(r.options.ScanStrategy, scanstrategy.Auto.String(), "") {
		r.options.ScanStrategy = p.Strategy
	}

	var httpHelper *input.Helper
	if opts := engine.ExecuterOptions(); opts != nil {
		httpHelper = opts.InputHelper
	}

	var reachFilter func(*templates.Template, *contextargs.MetaInput) bool
	var techFilterFn func(*templates.Template, *contextargs.MetaInput) bool
	var techIdx *techReachabilityIndex
	filteredReqs := baselineReqs

	if p.BuildReachability {
		idx, groups, err := r.buildHostReachability(finalTemplates, httpHelper, p.ProbePorts)
		if err != nil {
			r.Logger.Warning().Msgf("could not build host reachability index, continuing unfiltered: %s", err)
		} else {
			baseline, filtered := estimateGroupedExecutions(finalTemplates, groups, hostCount)
			filteredReqs = filtered
			saved := baseline - filtered
			pct := 0.0
			if baseline > 0 {
				pct = 100 * float64(saved) / float64(baseline)
			}
			for _, g := range groups {
				r.Logger.Info().Msgf("host-group %s: hosts=%d templates=%d", g.key, len(g.hosts), len(templatesForHostGroup(finalTemplates, g)))
			}
			r.Logger.Info().Msgf(
				"host-groups: groups=%d baseline_exec=%d filtered_exec=%d saved=%d (%.1f%%) mode=single-pass",
				len(groups), baseline, filtered, saved, pct,
			)
			if p.UseReachabilityFilter {
				reachFilter = idx.Allow
			}
		}
	}

	if p.UseTechFilter {
		var err error
		var cache *httprespcache.Cache
		if opts := engine.ExecuterOptions(); opts != nil {
			if opts.HTTPResponseCache == nil {
				opts.HTTPResponseCache = httprespcache.New()
			}
			cache = opts.HTTPResponseCache
		}
		techIdx, err = r.buildTechReachability(finalTemplates, httpHelper, cache)
		if err != nil {
			r.Logger.Warning().Msgf("could not build tech filter index, continuing without tech-filter: %s", err)
			if cache != nil {
				cache.Disable()
			}
			techIdx = nil
		} else {
			base, techFiltered := estimateTechFilteredExecutions(finalTemplates, techIdx, hostCount)
			// When stacked with reachability, take the more aggressive (lower) estimate
			// as a lower bound for progress; actual AND filter may skip more.
			if techFiltered < filteredReqs {
				filteredReqs = techFiltered
			}
			saved := base - techFiltered
			pct := 0.0
			if base > 0 {
				pct = 100 * float64(saved) / float64(base)
			}
			r.Logger.Info().Msgf(
				"tech-filter: baseline_exec=%d filtered_exec=%d saved=%d (%.1f%%) bound_templates=%d",
				base, techFiltered, saved, pct, techBound,
			)
			techFilterFn = techIdx.Allow
		}
	} else if opts := engine.ExecuterOptions(); opts != nil && opts.HTTPResponseCache != nil && !r.options.ResponseCache {
		// -tf set but planner skipped (e.g. no tech-bound templates): do not
		// alter request paths via an idle response cache. Keep it when the user
		// asked for -response-cache explicitly.
		opts.HTTPResponseCache.Disable()
	}

	p.ApplyFiltered(filteredReqs)
	if opts := engine.ExecuterOptions(); opts != nil {
		// The filters narrow the templates per target through the same
		// TargetScope as per-target profiles, on top of them. The engine then
		// skips the pairs, counts progress and narrows clusters as it does for
		// profiles.
		if filter := composeTemplateFilters(reachFilter, techFilterFn); filter != nil {
			profiles := opts.TargetScope
			opts.TargetScope = newPlanScope(profiles, filter, finalTemplates)
			undo = append(undo, func() { opts.TargetScope = profiles })
		}
		if opts.HTTPResponseCache != nil {
			undo = append(undo, func() {
				hits, misses, stores := opts.HTTPResponseCache.Stats()
				r.Logger.Info().Msgf("http-response-cache: hits=%d misses=%d stores=%d", hits, misses, stores)
				opts.HTTPResponseCache = nil
			})
		}
	}

	r.Logger.Info().Msgf("scan-plan: strategy=%s reach=%v tech=%v expected_req=%d reason=%s",
		r.options.ScanStrategy, p.UseReachabilityFilter, p.UseTechFilter, p.ExpectedRequests, p.Reason)

	return cleanup
}

// displayExecutionInfo prints parser stats, version info, and scan counts.
func (r *Runner) displayExecutionInfo(store *loader.Store) {
	// Display parser stats for templates loaded into the store.
	stats.Display(templates.TemplateSyntaxWarningStats)
	stats.Display(templates.TemplateSyntaxErrorStats)
	stats.Display(templates.TemplateRuntimeWarningStats)

	tmplCount := len(store.Templates())
	workflowCount := len(store.Workflows())
	if r.options.Verbose || (tmplCount == 0 && workflowCount == 0) {
		// Excluded-template stats are noisy during normal scans, but useful in verbose mode
		// and when no runnable templates remain.
		for _, capability := range templates.AllCapabilities() {
			stats.ForceDisplayWarning(capability.Stat())
		}
		stats.ForceDisplayWarning(templates.ExcludedWeakMatcherTemplateStats)
	}

	if tmplCount == 0 && workflowCount == 0 {
		if r.options.DAST {
			r.Logger.Warning().Msg("No DAST templates found")
		}
		stats.ForceDisplayWarning(templates.SkippedUnverifiedCodeTemplateStats)
		stats.ForceDisplayWarning(templates.SkippedUnverifiedJavascriptTemplateStats)
	} else {
		stats.DisplayAsWarning(templates.SkippedUnverifiedCodeTemplateStats)
		stats.DisplayAsWarning(templates.SkippedUnverifiedJavascriptTemplateStats)
	}

	stats.DisplayAsWarning(httpProtocol.SetThreadToCountZero)
	stats.ForceDisplayWarning(templates.SkippedUnverifiedTemplateStats)
	stats.ForceDisplayWarning(templates.SkippedRequestSignatureTemplateStats)
	stats.ForceDisplayWarning(templates.SkippedWorkflowStepStats)

	cfg := config.DefaultConfig

	updateutils.Aurora = r.colorizer
	gologger.Info().Msg(versionInfo(cfg, r.colorizer, config.Version, cfg.LatestNucleiVersion, "nuclei"))
	gologger.Info().Msg(templateVersionInfo(cfg, r.colorizer))
	if !HideAutoSaveMsg {
		if r.pdcpUploadErrMsg != "" {
			r.Logger.Warning().Msgf("%s", r.pdcpUploadErrMsg)
		} else {
			r.Logger.Info().Msgf("To view results on cloud dashboard, visit %v/scans upon scan completion.", pdcpauth.DashBoardURL)
		}
	}

	if tmplCount > 0 || workflowCount > 0 {
		if len(store.Templates()) > 0 {
			r.Logger.Info().Msgf("New templates added in latest release: %d", len(config.DefaultConfig.GetNewAdditions()))
			r.Logger.Info().Msgf("Templates loaded for current scan: %d", len(store.Templates()))
		}
		if len(store.Workflows()) > 0 {
			r.Logger.Info().Msgf("Workflows loaded for current scan: %d", len(store.Workflows()))
		}
		for k, value := range templates.SignatureStatsSnapshot() {
			if value > 0 {
				if k == templates.Unsigned && !r.options.Silent && !config.DefaultConfig.HideTemplateSigWarning {
					r.Logger.Warning().Msgf("Loading %d unsigned templates for scan. Use with caution.", value)
				} else {
					r.Logger.Info().Msgf("Executing %d signed templates from %s", value, k)
				}
			}
		}
	}

	if r.inputProvider.Count() > 0 {
		r.Logger.Info().Msgf("Targets loaded for current scan: %d", r.inputProvider.Count())
	}
}

func versionInfo(cfg *config.Config, colorizer *aurora.Aurora, version, latestVersion, versionType string) string {
	if !cfg.CanCheckForUpdates() {
		return fmt.Sprintf("Current %s version: %v (%s) - remove '-duc' flag to enable update checks", versionType, version, colorizer.BrightYellow("unknown"))
	}

	return fmt.Sprintf("Current %s version: %v %v", versionType, version, updateutils.GetVersionDescription(version, latestVersion))
}

func templateVersionInfo(cfg *config.Config, colorizer *aurora.Aurora) string {
	return versionInfo(cfg, colorizer, cfg.TemplateVersion, cfg.LatestNucleiTemplatesVersion, "nuclei-templates")
}

// SaveResumeConfig to file
func (r *Runner) SaveResumeConfig(path string) error {
	dir := filepath.Dir(path)
	if !fileutil.FolderExists(dir) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create resume directory %q: %w", dir, err)
		}
	}

	// The checkpoint says which input list its positions describe, so a resumed
	// scan can tell whether they still apply. A loaded checkpoint keeps its
	// digest until the final list is applied, so an early interrupt cannot pair
	// its positions with the digest of another list.
	// The lock is held from the digest to the snapshot: preflight and -uncover
	// take it to change the provider, so the positions the snapshot records
	// belong to the list the digest describes.
	r.resumeInputsDigestMu.Lock()
	if digest := r.savedInputsDigestLocked(); digest != "" {
		r.resumeCfg.SetInputsDigest(digest)
	}
	snapshot := r.resumeCfg.Snapshot()
	r.resumeInputsDigestMu.Unlock()

	data, err := json.MarshalIndent(snapshot, "", "\t")
	if err != nil {
		return fmt.Errorf("encode resume configuration: %w", err)
	}

	if err := os.WriteFile(path, data, permissionutil.ConfigFilePermission); err != nil {
		return fmt.Errorf("write resume configuration %q: %w", path, err)
	}

	return nil
}

// upload existing scan results to cloud with progress
func UploadResultsToCloud(options *types.Options) error {
	h := &pdcpauth.PDCPCredHandler{}
	creds, err := h.GetCreds()
	if err != nil {
		return errors.Wrap(err, "could not get credentials for cloud upload")
	}
	ctx := context.TODO()
	uploadWriter, err := pdcp.NewUploadWriter(ctx, options.Logger, creds)
	if err != nil {
		return errors.Wrap(err, "could not create upload writer")
	}
	if options.ScanID != "" {
		_ = uploadWriter.SetScanID(options.ScanID)
	}
	if options.ScanName != "" {
		uploadWriter.SetScanName(options.ScanName)
	}
	if options.TeamID != "" {
		uploadWriter.SetTeamID(options.TeamID)
	}

	// Open file to count the number of results first
	file, err := os.Open(options.ScanUploadFile)
	if err != nil {
		return errors.Wrap(err, "could not open scan upload file")
	}
	defer func() {
		_ = file.Close()
	}()

	options.Logger.Info().Msgf("Uploading scan results to cloud dashboard from %s", options.ScanUploadFile)
	queued, skipped, err := uploadJSONLResults(file, options.Logger, uploadWriter.Write)
	if err != nil {
		options.Logger.Warning().Msgf("Could not read %s: %s\n", options.ScanUploadFile, err)
	}
	if skipped > 0 {
		options.Logger.Warning().Msgf("Skipped %d line(s) of %s that could not be decoded or queued\n", skipped, options.ScanUploadFile)
	}
	options.Logger.Info().Msgf("Queued %d result(s) for upload; the upload completes when the writer closes", queued)
	uploadWriter.Close()
	return nil
}

// uploadJSONLResults decodes one result event per line and passes it to write.
// A line that cannot be decoded, or that write rejects (write only queues the
// event, uploads are sent in batches by the upload writer), is reported and
// skipped so the remaining lines are still uploaded. (A json.Decoder cannot be
// used for this: after a syntax error it returns the same error forever.)
func uploadJSONLResults(in io.Reader, logger *gologger.Logger, write func(*output.ResultEvent) error) (queued, skipped int, err error) {
	reader := bufio.NewReader(in)
	for lineNumber := 1; ; lineNumber++ {
		line, readErr := reader.ReadBytes('\n')
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			var event output.ResultEvent
			if decodeErr := json.Unmarshal(trimmed, &event); decodeErr != nil {
				logger.Warning().Msgf("Could not decode jsonl line %d: %s\n", lineNumber, decodeErr)
				skipped++
			} else if writeErr := write(&event); writeErr != nil {
				logger.Warning().Msgf("Could not queue jsonl line %d [%s] for upload: %s\n", lineNumber, event.TemplateID, writeErr)
				skipped++
			} else {
				queued++
			}
		}
		if readErr == io.EOF {
			return queued, skipped, nil
		}
		if readErr != nil {
			return queued, skipped, readErr
		}
	}
}

type WalkFunc func(reflect.Value, reflect.StructField)

// Walk traverses a struct and executes a callback function on each value in the struct.
// The interface{} passed to the function should be a pointer to a struct or a struct.
// WalkFunc is the callback function used for each value in the struct. It is passed the
// reflect.Value and reflect.Type properties of the value in the struct.
func Walk(s interface{}, callback WalkFunc) {
	structValue := reflect.ValueOf(s)
	if structValue.Kind() == reflect.Pointer {
		structValue = structValue.Elem()
	}
	if structValue.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < structValue.NumField(); i++ {
		field := structValue.Field(i)
		fieldType := structValue.Type().Field(i)
		if !fieldType.IsExported() {
			continue
		}
		if field.Kind() == reflect.Struct {
			Walk(field.Addr().Interface(), callback)
		} else if field.Kind() == reflect.Pointer && field.Elem().Kind() == reflect.Struct {
			Walk(field.Interface(), callback)
		} else {
			callback(field, fieldType)
		}
	}
}

// expandEndVars looks for values in a struct tagged with "yaml" and checks if they are prefixed with '$'.
// If they are, it will try to retrieve the value from the environment and if it exists, it will set the
// value of the field to that of the environment variable.
func expandEndVars(f reflect.Value, fieldType reflect.StructField) {
	if _, ok := fieldType.Tag.Lookup("yaml"); !ok {
		return
	}
	if f.Kind() == reflect.String {
		str := f.String()
		if strings.HasPrefix(str, "$") {
			env := strings.TrimPrefix(str, "$")
			retrievedEnv := os.Getenv(env)
			if retrievedEnv != "" {
				f.SetString(os.Getenv(env))
			}
		}
	}
}

func init() {
	HideAutoSaveMsg = env.GetEnvOrDefault("DISABLE_CLOUD_UPLOAD_WRN", false)
	EnableCloudUpload = env.GetEnvOrDefault("ENABLE_CLOUD_UPLOAD", false)
}

func newInteractshHTTPClient(options *types.Options) *retryablehttp.Client {
	httpOpts := retryablehttp.DefaultOptionsSingle
	httpOpts.Timeout = 20 * time.Second // for stability reasons
	if options.Timeout > 20 {
		httpOpts.Timeout = time.Duration(options.Timeout) * time.Second
	}
	if dialers := protocolstate.GetDialersWithId(options.ExecutionId); dialers != nil && dialers.Fastdialer != nil {
		// The pooled default keeps ProxyFromEnvironment and the TLS config that
		// INTERACTSH_TLS_VERIFY edits. Nuclei only exports HTTP_PROXY when -pi
		// is set, and that path uses the pooled client, so -proxy without -pi
		// still dials the interactsh server directly.
		transport := retryablehttp.DefaultReusePooledTransport()
		transport.DialContext = dialers.Fastdialer.Dial
		transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialers.Fastdialer.DialTLS(ctx, network, addr)
		}
		httpOpts.HttpClient = &http.Client{
			Transport: transport,
			Timeout:   httpOpts.Timeout,
		}
	}
	// in testing it was found most of times when interactsh failed, it was due to failure in registering /polling requests
	return retryablehttp.NewClient(httpOpts)
}
