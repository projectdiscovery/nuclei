package runner

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pkg/errors"

	"github.com/go-playground/validator/v10"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/server/proxy"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/installer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/csv"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/jsonexporter"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/jsonl"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/pdf"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/sarif"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/extensions"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	fileutil "github.com/projectdiscovery/utils/file"
	"github.com/projectdiscovery/utils/generic"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

const (
	// Default directory used to save protocols traffic
	DefaultDumpTrafficOutputFolder = "output"
)

var validateOptions = validator.New()

func ConfigureOptions() error {
	// with FileStringSliceOptions, FileNormalizedStringSliceOptions, FileCommaSeparatedStringSliceOptions
	// if file has the extension `.yaml` or `.json` we consider those as strings and not files to be read
	isFromFileFunc := func(s string) bool {
		return !config.IsTemplate(s)
	}
	goflags.FileNormalizedStringSliceOptions.IsFromFile = isFromFileFunc
	goflags.FileStringSliceOptions.IsFromFile = isFromFileFunc
	goflags.FileCommaSeparatedStringSliceOptions.IsFromFile = isFromFileFunc
	return nil
}

// readsTargetsFromStdin reports whether targets are read from a stdin pipe.
// Targets given with -u, -l, or uncover take its place: under cron, CI or an
// agent stdin is often a pipe nothing writes to or closes, and reading it
// would hold the scan until it does.
func readsTargetsFromStdin(options *types.Options, stdinIsPipe bool) bool {
	hasOtherTargets := len(options.Targets) > 0 || options.TargetsFilePath != "" || options.Uncover || len(options.UncoverQuery) > 0
	// a replay runs over stored events and has no targets to wait for
	return stdinIsPipe && !options.DisableStdin && !hasOtherTargets && options.ReplayFile == ""
}

// ParseOptions parses the command line flags provided by a user
func ParseOptions(options *types.Options) {
	options.Stdin = readsTargetsFromStdin(options, fileutil.HasStdin())

	// Read the inputs from env variables that not passed by flag.
	readEnvInputVars(options)

	// Read the inputs and configure the logging
	configureOutput(options)

	// Show the user the banner
	showBanner()

	if options.ShowVarDump {
		vardump.EnableVarDump = true
		vardump.Limit = options.VarDumpLimit
	}
	if options.ShowActions {
		options.Logger.Info().Msgf("Showing available headless actions: ")
		for action := range engine.ActionStringToAction {
			options.Logger.Print().Msgf("\t%s", action)
		}
		os.Exit(0)
	}

	defaultProfilesPath := filepath.Join(config.DefaultConfig.GetTemplateDir(), "profiles")
	if options.ListTemplateProfiles {
		options.Logger.Print().Msgf(
			"Listing available %v nuclei template profiles for %v",
			config.DefaultConfig.GetTemplateVersion(),
			config.DefaultConfig.TemplatesDirectory,
		)
		templatesRootDir := config.DefaultConfig.GetTemplateDir()
		err := filepath.WalkDir(defaultProfilesPath, func(iterItem string, d fs.DirEntry, err error) error {
			ext := filepath.Ext(iterItem)
			isYaml := ext == extensions.YAML || ext == extensions.YML
			if err != nil || d.IsDir() || !isYaml {
				return nil
			}
			if profileRelPath, err := filepath.Rel(templatesRootDir, iterItem); err == nil {
				options.Logger.Print().Msgf("%s (%s)\n", profileRelPath, strings.TrimSuffix(filepath.Base(iterItem), ext))
			}
			return nil
		})
		if err != nil {
			options.Logger.Error().Msgf("%s\n", err)
		}
		os.Exit(0)
	}
	if options.StoreResponseDir != DefaultDumpTrafficOutputFolder && !options.StoreResponse {
		options.Logger.Debug().Msgf("Store response directory specified, enabling \"store-resp\" flag automatically\n")
		options.StoreResponse = true
	}
	// Derived before validation: -uncover-query turns uncover on, and -plan
	// has to reject that before any target lookup starts.
	if options.UncoverQuery != nil {
		options.Uncover = true
		if len(options.UncoverEngine) == 0 {
			options.UncoverEngine = append(options.UncoverEngine, "shodan")
		}
	}
	// Validate the options passed by the user and if any
	// invalid options have been used, exit.
	if err := ValidateOptions(options); err != nil {
		options.Logger.Fatal().Msgf("Program exiting: %s\n", err)
	}

	// Load the resolvers if user asked for them
	loadResolvers(options)

	err := protocolinit.Init(options)
	if err != nil {
		options.Logger.Fatal().Msgf("Could not initialize protocols: %s\n", err)
	}

	// Set GitHub token in env variable. runner.getGHClientWithToken() reads token from env
	if options.GitHubToken != "" && os.Getenv("GITHUB_TOKEN") != options.GitHubToken {
		_ = os.Setenv("GITHUB_TOKEN", options.GitHubToken)
	}

	if options.OfflineHTTP {
		options.DisableHTTPProbe = true
	}
}

// ValidateOptions validates the configuration options passed
func ValidateOptions(options *types.Options) error {
	if err := validateOptions.Struct(options); err != nil {
		if _, ok := err.(*validator.InvalidValidationError); ok {
			return err
		}
		errs := []string{}
		for _, err := range err.(validator.ValidationErrors) {
			errs = append(errs, err.Namespace()+": "+err.Tag())
		}
		return errors.Wrap(errors.New(strings.Join(errs, ", ")), "validation failed for these fields")
	}
	if err := validatePlanOptions(options); err != nil {
		return err
	}
	if err := validateVerifyTLS(options); err != nil {
		return err
	}
	if options.AutoTech && options.AutomaticScan {
		return errors.New("-auto-tech cannot be used with -automatic-scan, which runs only the templates its tags select")
	}
	if options.AutoTech && options.Resume != "" {
		return errors.New("-auto-tech cannot be used with -resume, which does not keep what the tech templates detected")
	}
	if options.Verbose && options.Silent {
		return errors.New("both verbose and silent mode specified")
	}
	if err := validateInteractshFeedOptions(options); err != nil {
		return err
	}
	if err := validateInteractshCacheOptions(options); err != nil {
		return err
	}

	if (options.HeadlessOptionalArguments != nil || options.ShowBrowser || options.UseInstalledChrome) && !options.Headless {
		return errors.New("headless mode (-headless) is required if -ho, -sb, -sc or -lha are set")
	}

	if options.FollowHostRedirects && options.FollowRedirects {
		return errors.New("both follow host redirects and follow redirects specified")
	}
	if options.ShouldFollowHTTPRedirects() && options.DisableRedirects {
		return errors.New("both follow redirects and disable redirects specified")
	}
	switch options.UpdateTemplatesChannel {
	case "", installer.TemplatesChannelStable, installer.TemplatesChannelLatest:
	default:
		return fmt.Errorf("invalid templates update channel %q, must be %q or %q", options.UpdateTemplatesChannel, installer.TemplatesChannelStable, installer.TemplatesChannelLatest)
	}
	// A rate limit is a count per window: 0 means unlimited, which the limiter
	// treats as no limit at all, but a negative count or window has no meaning.
	// It is refused here instead of reaching the limiter, where a negative count
	// becomes a huge unsigned limit and a negative window panics the ticker.
	if options.RateLimit < 0 {
		return fmt.Errorf("-rate-limit cannot be negative, got %d (0 means unlimited)", options.RateLimit)
	}
	if options.RateLimitDuration < 0 {
		return fmt.Errorf("-rate-limit-duration cannot be negative, got %s (0 is replaced by one second when -rate-limit is set)", options.RateLimitDuration)
	}
	if options.RateLimitMinute < 0 {
		return fmt.Errorf("-rate-limit-minute cannot be negative, got %d", options.RateLimitMinute)
	}
	// A negative timeout reaches the HTTP client as a negative duration, which it
	// reads as no timeout at all: a user who asked for a shorter wait gets an
	// unbounded one. The message says nothing about what 0 does, because 0 is not
	// "no timeout": HTTP requests keep their own bounds and a network template
	// gets a deadline that has already passed.
	if options.Timeout < 0 {
		return fmt.Errorf("-timeout cannot be negative, got %d", options.Timeout)
	}

	// loading the proxy server list from file or cli and test the connectivity
	if err := loadProxyServers(options); err != nil {
		return err
	}
	if err := validateReplayProxy(options.ReplayProxy); err != nil {
		return err
	}
	if options.Validate {
		validateTemplatePaths(options.Logger, config.DefaultConfig.TemplatesDirectory, options.Templates, options.Workflows)
	}
	if options.DAST {
		if err := validateDASTOptions(options); err != nil {
			return err
		}
	}

	// Verify if any of the client certificate options were set since it requires all three to work properly
	if options.HasClientCertificates() {
		if generic.EqualsAny("", options.ClientCertFile, options.ClientKeyFile, options.ClientCAFile) {
			return errors.New("if a client certification option is provided, then all three must be provided")
		}
		validateCertificatePaths(options.Logger, options.ClientCertFile, options.ClientKeyFile, options.ClientCAFile)
	}
	// Verify AWS secrets are passed if a S3 template bucket is passed
	if options.AwsBucketName != "" && options.UpdateTemplates && !options.AwsTemplateDisableDownload {
		missing := validateMissingS3Options(options)
		if missing != nil {
			return fmt.Errorf("aws s3 bucket details are missing. Please provide %s", strings.Join(missing, ","))
		}
	}

	// Verify Azure connection configuration is passed if the Azure template bucket is passed
	if options.AzureContainerName != "" && options.UpdateTemplates && !options.AzureTemplateDisableDownload {
		missing := validateMissingAzureOptions(options)
		if missing != nil {
			return fmt.Errorf("azure connection details are missing. Please provide %s", strings.Join(missing, ","))
		}
	}

	// Verify that all GitLab options are provided if the GitLab server or token is provided
	if len(options.GitLabTemplateRepositoryIDs) != 0 && options.UpdateTemplates && !options.GitLabTemplateDisableDownload {
		missing := validateMissingGitLabOptions(options)
		if missing != nil {
			return fmt.Errorf("gitlab server details are missing. Please provide %s", strings.Join(missing, ","))
		}
	}

	// An empty -iv leaves one unpinned target so the dialer can fall back
	// between address families. -sa resolves and scans every selected address.
	// Explicit -iv 4, -iv 6 and -iv 4,6 retain their usual selection semantics.
	for _, ipv := range options.IPVersion {
		if ipv != "4" && ipv != "6" {
			return fmt.Errorf("unsupported ip version: %s", ipv)
		}
	}
	return nil
}

func validateMissingS3Options(options *types.Options) []string {
	var missing []string
	if options.AwsBucketName == "" {
		missing = append(missing, "AWS_TEMPLATE_BUCKET")
	}
	if options.AwsProfile == "" {
		var missingCreds []string
		if options.AwsAccessKey == "" {
			missingCreds = append(missingCreds, "AWS_ACCESS_KEY")
		}
		if options.AwsSecretKey == "" {
			missingCreds = append(missingCreds, "AWS_SECRET_KEY")
		}
		if options.AwsRegion == "" {
			missingCreds = append(missingCreds, "AWS_REGION")
		}

		missing = append(missing, missingCreds...)

		if len(missingCreds) > 0 {
			missing = append(missing, "AWS_PROFILE")
		}
	}

	return missing
}

func validateMissingAzureOptions(options *types.Options) []string {
	var missing []string
	if options.AzureTenantID == "" {
		missing = append(missing, "AZURE_TENANT_ID")
	}
	if options.AzureClientID == "" {
		missing = append(missing, "AZURE_CLIENT_ID")
	}
	if options.AzureClientSecret == "" {
		missing = append(missing, "AZURE_CLIENT_SECRET")
	}
	if options.AzureServiceURL == "" {
		missing = append(missing, "AZURE_SERVICE_URL")
	}
	if options.AzureContainerName == "" {
		missing = append(missing, "AZURE_CONTAINER_NAME")
	}
	return missing
}

func validateMissingGitLabOptions(options *types.Options) []string {
	var missing []string
	if options.GitLabToken == "" {
		missing = append(missing, "GITLAB_TOKEN")
	}
	if len(options.GitLabTemplateRepositoryIDs) == 0 {
		missing = append(missing, "GITLAB_REPOSITORY_IDS")
	}

	return missing
}

func validateDASTOptions(options *types.Options) error {
	// Ensure the DAST server token meets minimum length requirement
	if len(options.DASTServerToken) > 0 && len(options.DASTServerToken) < 16 {
		return fmt.Errorf("DAST server token must be at least 16 characters long")
	}
	if options.DASTProxy {
		if _, _, err := proxy.ParseAuth(options.DASTProxyAuth); err != nil {
			return err
		}
	}
	return nil
}

// LoadReportingOptionsFromBytes parses YAML reporting-config bytes into a
// *reporting.Options with env-var expansion, matching the CLI's -report-config.
func LoadReportingOptionsFromBytes(data []byte) (*reporting.Options, error) {
	reportingOptions := &reporting.Options{}
	if err := yaml.DecodeAndValidateStrict(bytes.NewReader(data), reportingOptions); err != nil {
		return nil, errors.Wrap(err, "could not parse reporting config file")
	}
	Walk(reportingOptions, expandEndVars)
	return reportingOptions, nil
}

func createReportingOptions(options *types.Options) (*reporting.Options, error) {
	var reportingOptions = &reporting.Options{}
	if options.ReportingConfig != "" {
		file, err := os.Open(options.ReportingConfig)
		if err != nil {
			return nil, errors.Wrap(err, "could not open reporting config file")
		}
		defer func() {
			_ = file.Close()
		}()

		if err := yaml.DecodeAndValidateStrict(file, reportingOptions); err != nil {
			return nil, errors.Wrap(err, "could not parse reporting config file")
		}
		Walk(reportingOptions, expandEndVars)
	}
	if options.MarkdownExportDirectory != "" {
		reportingOptions.MarkdownExporter = &markdown.Options{
			Directory: options.MarkdownExportDirectory,
			OmitRaw:   options.OmitRawRequests,
			SortMode:  options.MarkdownExportSortMode,
		}
	}
	if options.SarifExport != "" {
		reportingOptions.SarifExporter = &sarif.Options{
			File:    options.SarifExport,
			OmitRaw: options.OmitRawRequests,
		}
	}
	if options.JSONExport != "" {
		reportingOptions.JSONExporter = &jsonexporter.Options{
			File:    options.JSONExport,
			OmitRaw: options.OmitRawRequests,
		}
	}
	// Combine options.
	if options.JSONLExport != "" {
		// Combine the CLI options with the config file options with the CLI options taking precedence
		if reportingOptions.JSONLExporter != nil {
			reportingOptions.JSONLExporter.File = options.JSONLExport
			reportingOptions.JSONLExporter.OmitRaw = options.OmitRawRequests
		} else {
			reportingOptions.JSONLExporter = &jsonl.Options{
				File:    options.JSONLExport,
				OmitRaw: options.OmitRawRequests,
			}
		}
	}
	if options.CSVExport != "" {
		// Combine the CLI options with the config file options with the CLI options taking precedence
		if reportingOptions.CSVExporter != nil {
			reportingOptions.CSVExporter.File = options.CSVExport
			reportingOptions.CSVExporter.OmitRaw = options.OmitRawRequests
		} else {
			reportingOptions.CSVExporter = &csv.Options{
				File:    options.CSVExport,
				OmitRaw: options.OmitRawRequests,
			}
		}
	}
	if options.PDFExport != "" {
		if reportingOptions.PDFExporter != nil {
			reportingOptions.PDFExporter.File = options.PDFExport
			reportingOptions.PDFExporter.OmitRaw = options.OmitRawRequests
		} else {
			reportingOptions.PDFExporter = &pdf.Options{
				File:    options.PDFExport,
				OmitRaw: options.OmitRawRequests,
			}
		}
	}

	reportingOptions.OmitRaw = options.OmitRawRequests
	reportingOptions.ExecutionId = options.ExecutionId
	return reportingOptions, nil
}

// configureOutput configures the output logging levels to be displayed on the screen
func configureOutput(options *types.Options) {
	if options.NoColor {
		options.Logger.SetFormatter(formatter.NewCLI(true))
	}
	// If the user desires verbose output, show verbose output
	if options.Debug || options.DebugRequests || options.DebugResponse {
		options.Logger.SetMaxLevel(levels.LevelDebug)
	}
	// Debug takes precedence before verbose
	// because debug is a lower logging level.
	if options.Verbose || options.Validate {
		options.Logger.SetMaxLevel(levels.LevelVerbose)
	}
	if options.NoColor {
		options.Logger.SetFormatter(formatter.NewCLI(true))
	}
	if options.Silent {
		options.Logger.SetMaxLevel(levels.LevelSilent)
	}

	// disable standard logger (ref: https://github.com/golang/go/issues/19895)
	// logutil.DisableDefaultLogger()
}

// loadResolvers loads resolvers from both user-provided flags and file
func loadResolvers(options *types.Options) {
	if options.ResolversFile == "" {
		return
	}

	file, err := os.Open(options.ResolversFile)
	if err != nil {
		options.Logger.Fatal().Msgf("Could not open resolvers file: %s\n", err)
	}
	defer func() {
		_ = file.Close()
	}()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if part := normalizeResolver(scanner.Text()); part != "" {
			options.InternalResolversList = append(options.InternalResolversList, part)
		}
	}
	if err := scanner.Err(); err != nil {
		options.Logger.Fatal().Msgf("Could not read resolvers file: %s\n", err)
	}
}

// normalizeResolver turns one resolvers file line into host:port, adding the
// default port 53 when none is given. It trims surrounding whitespace (a CRLF
// file leaves a trailing \r), skips blank and # comment lines (returning ""),
// and brackets a bare IPv6 address, which holds colons but no port.
//
// A line with a protocol prefix (udp:, tcp:, dot:, doh:) is passed through
// unchanged: retryabledns strips the prefix and applies its own default port,
// 53 or 853 for dot:, so adding one here would only duplicate that rule. A
// prefixed line therefore stays without a port if the file gave none.
func normalizeResolver(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	if addr, err := netip.ParseAddr(line); err == nil {
		return net.JoinHostPort(addr.String(), "53")
	}
	if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
		return line + ":53"
	}
	if strings.Contains(line, ":") {
		return line
	}
	return line + ":53"
}

func validateTemplatePaths(logger *gologger.Logger, templatesDirectory string, templatePaths, workflowPaths []string) {
	allGivenTemplatePaths := append(templatePaths, workflowPaths...)
	for _, templatePath := range allGivenTemplatePaths {
		if templatesDirectory != templatePath && filepath.IsAbs(templatePath) {
			fileInfo, err := os.Stat(templatePath)
			if err == nil && fileInfo.IsDir() {
				relativizedPath, err2 := filepath.Rel(templatesDirectory, templatePath)
				if err2 != nil || (len(relativizedPath) >= 2 && relativizedPath[:2] == "..") {
					logger.Warning().Msgf("The given path (%s) is outside the default template directory path (%s)! "+
						"Referenced sub-templates with relative paths in workflows will be resolved against the default template directory.", templatePath, templatesDirectory)
					break
				}
			}
		}
	}
}

func validateCertificatePaths(logger *gologger.Logger, certificatePaths ...string) {
	for _, certificatePath := range certificatePaths {
		if !fileutil.FileExists(certificatePath) {
			// The provided path to the PEM certificate does not exist for the client authentication. As this is
			// required for successful authentication, log and return an error
			logger.Fatal().Msgf("The given path (%s) to the certificate does not exist!", certificatePath)
			break
		}
	}
}

// Read the input from env and set options
func readEnvInputVars(options *types.Options) {
	options.GitHubToken = os.Getenv("GITHUB_TOKEN")
	repolist := os.Getenv("GITHUB_TEMPLATE_REPO")
	if repolist != "" {
		options.GitHubTemplateRepo = append(options.GitHubTemplateRepo, stringsutil.SplitAny(repolist, ",")...)
	}

	// GitLab options for downloading templates from a repository
	options.GitLabServerURL = os.Getenv("GITLAB_SERVER_URL")
	if options.GitLabServerURL == "" {
		options.GitLabServerURL = "https://gitlab.com"
	}
	options.GitLabToken = os.Getenv("GITLAB_TOKEN")
	repolist = os.Getenv("GITLAB_REPOSITORY_IDS")
	// Convert the comma separated list of repository IDs to a list of integers
	if repolist != "" {
		for _, repoID := range stringsutil.SplitAny(repolist, ",") {
			// Attempt to convert the repo ID to an integer
			repoIDInt, err := strconv.Atoi(repoID)
			if err != nil {
				options.Logger.Warning().Msgf("Invalid GitLab template repository ID: %s", repoID)
				continue
			}

			// Add the int repository ID to the list
			options.GitLabTemplateRepositoryIDs = append(options.GitLabTemplateRepositoryIDs, repoIDInt)
		}
	}

	// AWS options for downloading templates from an S3 bucket
	options.AwsAccessKey = os.Getenv("AWS_ACCESS_KEY")
	options.AwsSecretKey = os.Getenv("AWS_SECRET_KEY")
	options.AwsBucketName = os.Getenv("AWS_TEMPLATE_BUCKET")
	options.AwsRegion = os.Getenv("AWS_REGION")
	options.AwsProfile = os.Getenv("AWS_PROFILE")

	// Azure options for downloading templates from an Azure Blob Storage container
	options.AzureContainerName = os.Getenv("AZURE_CONTAINER_NAME")
	options.AzureTenantID = os.Getenv("AZURE_TENANT_ID")
	options.AzureClientID = os.Getenv("AZURE_CLIENT_ID")
	options.AzureClientSecret = os.Getenv("AZURE_CLIENT_SECRET")
	options.AzureServiceURL = os.Getenv("AZURE_SERVICE_URL")

	// Custom public keys for template verification
	options.CodeTemplateSignaturePublicKey = os.Getenv("NUCLEI_SIGNATURE_PUBLIC_KEY")
	options.CodeTemplateSignatureAlgorithm = os.Getenv("NUCLEI_SIGNATURE_ALGORITHM")

	// General options to disable the template download locations from being used.
	// This will override the default behavior of downloading templates from the default locations as well as the
	// custom locations.
	// The primary use-case is when the user wants to use custom templates only and does not want to download any
	// templates from the default locations or is unable to connect to the public internet.
	options.PublicTemplateDisableDownload = getBoolEnvValue("DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD")
	options.GitHubTemplateDisableDownload = getBoolEnvValue("DISABLE_NUCLEI_TEMPLATES_GITHUB_DOWNLOAD")
	options.GitLabTemplateDisableDownload = getBoolEnvValue("DISABLE_NUCLEI_TEMPLATES_GITLAB_DOWNLOAD")
	options.AwsTemplateDisableDownload = getBoolEnvValue("DISABLE_NUCLEI_TEMPLATES_AWS_DOWNLOAD")
	options.AzureTemplateDisableDownload = getBoolEnvValue("DISABLE_NUCLEI_TEMPLATES_AZURE_DOWNLOAD")

	// Options to modify the behavior of exporters
	options.MarkdownExportSortMode = strings.ToLower(os.Getenv("MARKDOWN_EXPORT_SORT_MODE"))
	// If the user has not specified a valid sort mode, use the default
	if options.MarkdownExportSortMode != "template" && options.MarkdownExportSortMode != "severity" && options.MarkdownExportSortMode != "host" {
		options.MarkdownExportSortMode = ""
	}
}

func getBoolEnvValue(key string) bool {
	value := os.Getenv(key)
	return strings.EqualFold(value, "true")
}

// validateInteractshCacheOptions refuses the cache values that cannot mean
// anything, before the scan starts. interactsh.New already refuses them, but the
// runner only stops on that error in feed mode, so on the command line the run
// used to continue without an interactsh client and skip every out-of-band
// template. Zero keeps its meaning: it selects the default.
func validateInteractshCacheOptions(options *types.Options) error {
	if options.InteractionsCacheSize < 0 {
		return fmt.Errorf("-interactions-cache-size cannot be negative, got %d", options.InteractionsCacheSize)
	}
	if options.InteractionsEviction < 0 {
		return fmt.Errorf("-interactions-eviction cannot be negative, got %d", options.InteractionsEviction)
	}
	if options.InteractionsPollDuration < 0 {
		return fmt.Errorf("-interactions-poll-duration cannot be negative, got %d", options.InteractionsPollDuration)
	}
	return nil
}

// validateInteractshFeedOptions checks feed mode: all three of its flags,
// and none of the flags that pick or disable an interactsh server.
func validateInteractshFeedOptions(options *types.Options) error {
	if options.InteractshFeed == "" && options.InteractshCorrelationID == "" && options.InteractshDomain == "" {
		return nil
	}
	if options.NoInteractsh {
		return errors.New("-no-interactsh cannot be used with -interactsh-feed")
	}
	if options.InteractshURL != "" || options.InteractshToken != "" {
		return errors.New("-interactsh-server and -interactsh-token cannot be used with -interactsh-feed")
	}
	if err := interactsh.ValidateFeedOptions(options.InteractshCorrelationID, options.InteractshDomain, options.InteractshFeed); err != nil {
		return err
	}
	return interactsh.CheckFeedFile(options.InteractshFeed)
}

// validatePlanOptions rejects options that change the templates or targets
// only once scanning starts, which a plan written beforehand cannot show.
func validatePlanOptions(options *types.Options) error {
	if options.RunPlanFile != "" && options.PlanFile != "" {
		return errors.New("-plan cannot be used with -run-plan")
	}
	if options.RunPlanFile != "" && options.Resume != "" {
		return errors.New("-run-plan cannot be used with -resume, the plan's done log resumes it")
	}
	if options.PlanFile == "" && options.RunPlanFile == "" {
		return nil
	}
	// -automatic-scan builds its own engine, so a plan set on the main engine
	// would never be consulted. The other flags change the targets only after
	// a plan has been written.
	flag := "-plan"
	if options.PlanFile == "" {
		flag = "-run-plan"
	}
	switch {
	case options.AutomaticScan:
		return fmt.Errorf("%s cannot be used with -automatic-scan, which picks templates while scanning", flag)
	case options.AutoTech:
		return fmt.Errorf("%s cannot be used with -auto-tech, which picks templates while scanning", flag)
	case options.Uncover || len(options.UncoverQuery) > 0:
		return fmt.Errorf("%s cannot be used with -uncover, which finds targets over the network", flag)
	case options.PreflightPortScan:
		return fmt.Errorf("%s cannot be used with -preflight-portscan, which drops targets after scanning their ports", flag)
	case options.DASTServer || options.DASTProxy:
		return fmt.Errorf("%s cannot be used with -dast-server or -dast-proxy, which start a server instead of writing a plan", flag)
	}
	return nil
}

// validateVerifyTLS refuses the options -verify-tls cannot honor: -tlsi
// dials through utls, whose handshake it does not verify, and a headless
// browser runs with certificate errors ignored.
func validateVerifyTLS(options *types.Options) error {
	if !options.VerifyTLS {
		return nil
	}
	if options.TlsImpersonate {
		return errors.New("-verify-tls cannot be used with -tlsi: the impersonated tls handshake does not verify the certificate")
	}
	if options.Headless {
		return errors.New("-verify-tls cannot be used with -headless: the browser does not verify the certificate")
	}
	return nil
}
