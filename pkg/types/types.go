package types

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	folderutil "github.com/projectdiscovery/utils/folder"
	unitutils "github.com/projectdiscovery/utils/unit"
	"github.com/rs/xid"
)

const DefaultTemplateLoadingConcurrency = 50

// Values of Options.ExecutionOrder.
const (
	// ExecutionOrderPath runs templates in the order they were loaded, which is
	// sorted by path.
	ExecutionOrderPath = "path"
	// ExecutionOrderTiered runs clusters and fingerprinting first and the
	// noisiest templates (CVEs, intrusive) last, so a target that blocks the
	// scanner does so after the cheap checks have run.
	ExecutionOrderTiered = "tiered"
)

var (
	// ErrNoMoreRequests is internal error to indicate that generator has no more requests to generate
	ErrNoMoreRequests = io.EOF
)

// LoadHelperFileFunction can be used to load a helper file.
type LoadHelperFileFunction func(helperFile, templatePath string, catalog catalog.Catalog) (io.ReadCloser, error)

// Options contains the configuration options for nuclei scanner.
type Options struct {
	// Tags contains a list of tags to execute templates for. Multiple paths
	// can be specified with -l flag and -tags can be used in combination with
	// the -l flag.
	Tags goflags.StringSlice
	// ExcludeTags is the list of tags to exclude
	ExcludeTags goflags.StringSlice
	// Workflows specifies any workflows to run by nuclei
	Workflows goflags.StringSlice
	// WorkflowURLs specifies URLs to a list of workflows to use
	WorkflowURLs goflags.StringSlice
	// Templates specifies the template/templates to use
	Templates goflags.StringSlice
	// TemplateURLs specifies URLs to a list of templates to use
	TemplateURLs goflags.StringSlice
	// AITemplatePrompt specifies prompt to generate template using AI
	AITemplatePrompt string
	// RemoteTemplates specifies list of allowed URLs to load remote templates from
	RemoteTemplateDomainList goflags.StringSlice
	// 	ExcludedTemplates  specifies the template/templates to exclude
	ExcludedTemplates goflags.StringSlice
	// ExcludeMatchers is a list of matchers to exclude processing
	ExcludeMatchers goflags.StringSlice
	// CustomHeaders is the list of custom global headers to send with each request.
	CustomHeaders goflags.StringSlice
	// Vars is the list of custom global vars
	Vars goflags.RuntimeMap
	// Severities filters templates based on their severity and only run the matching ones.
	Severities severity.Severities
	// ExcludeSeverities specifies severities to exclude
	ExcludeSeverities severity.Severities
	// Authors filters templates based on their author and only run the matching ones.
	Authors goflags.StringSlice
	// Protocols contains the protocols to be allowed executed
	Protocols types.ProtocolTypes
	// ExcludeProtocols contains protocols to not be executed
	ExcludeProtocols types.ProtocolTypes
	// IncludeTags includes specified tags to be run even while being in denylist
	IncludeTags goflags.StringSlice
	// IncludeTemplates includes specified templates to be run even while being in denylist
	IncludeTemplates goflags.StringSlice
	// IncludeIds includes specified ids to be run even while being in denylist
	IncludeIds goflags.StringSlice
	// ExcludeIds contains templates ids to not be executed
	ExcludeIds goflags.StringSlice
	// InternalResolversList is the list of internal resolvers to use
	InternalResolversList []string
	// ProjectPath allows nuclei to use a user defined project folder
	ProjectPath string
	// InteractshURL is the URL for the interactsh server.
	InteractshURL string
	// Interactsh Authorization header value for self-hosted servers
	InteractshToken string
	// InteractshCorrelationID, InteractshDomain and InteractshFeed select feed
	// mode: interaction URLs come from a registration another program owns
	// (its correlation id, under its domain) and its interactions are read from
	// the feed file that program appends to, so nuclei registers with no server.
	InteractshCorrelationID string
	InteractshDomain        string
	InteractshFeed          string
	// Target URLs/Domains to scan using a template
	Targets goflags.StringSlice
	// ExcludeTargets URLs/Domains to exclude from scanning
	ExcludeTargets goflags.StringSlice
	// TargetsFilePath specifies the targets from a file to scan using templates.
	TargetsFilePath string
	// Resume the scan from the state stored in the resume config file
	Resume string
	// Output is the file to write found results to.
	Output string
	// ProxyInternal requests
	ProxyInternal bool
	// Show all supported DSL signatures
	ListDslSignatures bool
	// List of HTTP(s)/SOCKS5 proxy to use (comma separated or file input)
	Proxy goflags.StringSlice
	// ReplayProxy re-sends the requests that produced a finding through this proxy
	ReplayProxy string
	// AliveProxy is the alive proxy to use
	AliveHttpProxy string
	// AliveSocksProxy is the alive socks proxy to use
	AliveSocksProxy string
	// TemplatesDirectory is the directory to use for storing templates
	NewTemplatesDirectory string
	// TraceLogFile specifies a file to write with the trace of all requests
	TraceLogFile string
	// ErrorLogFile specifies a file to write with the errors of all requests
	ErrorLogFile string
	// ReportingDB is the db for report storage as well as deduplication
	ReportingDB string
	// ReportingConfig is the config file for nuclei reporting module
	ReportingConfig string
	// MarkdownExportDirectory is the directory to export reports in Markdown format
	MarkdownExportDirectory string
	// MarkdownExportSortMode is the method to sort the markdown reports (options: severity, template, host, none)
	MarkdownExportSortMode string
	// SarifExport is the file to export sarif output format to
	SarifExport string
	// ResolversFile is a file containing resolvers for nuclei.
	ResolversFile string
	// StatsInterval is the number of seconds to display stats after
	StatsInterval int
	// MetricsPort is the port to show metrics on
	MetricsPort int
	// MaxHostError is the maximum number of errors allowed for a host
	MaxHostError int
	// TrackError contains additional error messages that count towards the maximum number of errors allowed for a host
	TrackError goflags.StringSlice
	// NoHostErrors disables host skipping after maximum number of errors
	NoHostErrors bool
	// BulkSize is the of targets analyzed in parallel for each template
	BulkSize int
	// TemplateThreads is the number of templates executed in parallel
	TemplateThreads int
	// TemplateThreadsAuto is set when -c was not given and TemplateThreads was
	// filled in by ResolveTemplateThreads.
	TemplateThreadsAuto bool
	// HeadlessBulkSize is the of targets analyzed in parallel for each headless template
	HeadlessBulkSize int
	// HeadlessTemplateThreads is the number of headless templates executed in parallel
	HeadlessTemplateThreads int
	// Timeout is the seconds to wait for a response from the server.
	Timeout int
	// Retries is the number of times to retry the request
	Retries int
	// Rate-Limit is the maximum number of requests per specified target
	RateLimit int
	// Rate Limit Duration interval between burst resets
	RateLimitDuration time.Duration
	// Rate-Limit is the maximum number of requests per minute for specified target
	// Deprecated: Use RateLimitDuration - automatically set Rate Limit Duration to 60 seconds
	RateLimitMinute int
	// PageTimeout is the maximum time to wait for a page in seconds
	PageTimeout int
	// InteractionsCacheSize is the number of interaction-url->req to keep in cache at a time.
	InteractionsCacheSize int
	// InteractionsPollDuration is the number of seconds to wait before each interaction poll
	InteractionsPollDuration int
	// Eviction is the number of seconds after which to automatically discard
	// interaction requests.
	InteractionsEviction int
	// InteractionsCoolDownPeriod is additional seconds to wait for interactions after closing
	// of the poller.
	InteractionsCoolDownPeriod int
	// MaxRedirects is the maximum numbers of redirects to be followed.
	MaxRedirects int
	// FollowRedirects enables following redirects for http request module
	FollowRedirects bool
	// FollowRedirects enables following redirects for http request module only on the same host
	FollowHostRedirects bool
	// OfflineHTTP is a flag that specific offline processing of http response
	// using same matchers/extractors from http protocol without the need
	// to send a new request, reading responses from a file.
	OfflineHTTP bool
	// Force HTTP2 requests
	ForceAttemptHTTP2 bool
	// StatsJSON writes stats output in JSON format
	StatsJSON bool
	// CDPEndpoint specifies the endpoint for Chrome DevTools Protocol (CDP)
	CDPEndpoint string
	// Headless specifies whether to allow headless mode templates
	Headless bool
	// ShowBrowser specifies whether the show the browser in headless mode
	ShowBrowser bool
	// HeadlessOptionalArguments specifies optional arguments to pass to Chrome
	HeadlessOptionalArguments goflags.StringSlice
	// DisableClustering disables clustering of templates
	DisableClustering bool
	// UseInstalledChrome skips chrome install and use local instance
	UseInstalledChrome bool
	// SystemResolvers enables override of nuclei's DNS client opting to use system resolver stack.
	SystemResolvers bool
	// ShowActions displays a list of all headless actions
	ShowActions bool
	// Deprecated: Enabled by default through clistats . Metrics enables display of metrics via an http endpoint
	Metrics bool
	// Debug mode allows debugging request/responses for the engine
	Debug bool
	// DebugRequests mode allows debugging request for the engine
	DebugRequests bool
	// DebugResponse mode allows debugging response for the engine
	DebugResponse bool
	// DisableHTTPProbe disables http probing feature of input normalization
	DisableHTTPProbe bool
	// PreflightPortScan enables a preflight resolve + TCP portscan and filters targets
	// before running templates. Disabled by default.
	PreflightPortScan bool
	// DisableServicePlacement turns off skipping JS templates whose only
	// protocol libraries cannot speak HTTP (SMB, SSH, MySQL, ...) on an input
	// port that answered HTTP. Placement is on by default.
	DisableServicePlacement bool
	// DisableAdaptiveConcurrency turns off the per-endpoint limit that adapts
	// in-flight requests to each endpoint's latency and errors. On by default.
	DisableAdaptiveConcurrency bool
	// HostBackoff slows a host down when it signals it is being overloaded
	// (429, a run of 403s, or transport failures) instead of scanning it at full
	// rate until it blocks the scanner. Opt-in, since it changes scan pacing.
	HostBackoff bool
	// HostBackoffMax caps the per-host backoff delay.
	HostBackoffMax time.Duration
	// AutoCalibrate drops HTTP matches whose response is the page the host
	// serves for any missing path. Opt-in, since it sends a few probes per host
	// that has a match.
	AutoCalibrate bool
	// MaxURLsPerPattern caps how many targets sharing one structural shape
	// (/user/1, /user/2, ...) are scanned. Zero, the default, scans every
	// target: dropping one means never scanning it.
	MaxURLsPerPattern int
	// DisableURLNormalization keeps every target exactly as supplied, instead of
	// collapsing URLs that address the same resource (host case, fragment,
	// default port, trailing slash, tracking parameters) before deduplication.
	DisableURLNormalization bool
	// PerHostRateLimit enables per-host rate limiting for HTTP requests.
	// When enabled, each host gets its own rate limiter and global rate limit becomes unlimited.
	// Disabled by default.
	PerHostRateLimit bool
	// PerHostRateLimitPoolSize bounds the number of remembered HTTP host
	// limiters. Zero uses the default bounded pool. A negative value retains
	// every host for the lifetime of the scan protocol state; embedders should
	// use that mode only when they provide bounded scan-lifetime cleanup.
	PerHostRateLimitPoolSize int
	// EnableHTTPCache enables HTTP caching (RFC 9111) for requests
	//
	// NOTE(dwisiswant0): this is experimental and might be enabled by default
	// in the future releases.
	EnableHTTPCache bool
	// LeaveDefaultPorts skips normalization of default ports
	LeaveDefaultPorts bool
	// AutomaticScan enables automatic tech based template execution
	AutomaticScan bool
	// AutoTech runs the tech templates first and skips, on each target, the
	// templates bound to products they did not detect there.
	AutoTech bool
	// Silent suppresses any extra text and only writes found URLs on screen.
	Silent bool
	// Validate validates the templates passed to nuclei.
	Validate bool
	// PlanFile is where the work a scan would do is written as JSON lines;
	// nuclei exits after writing it, without sending requests.
	PlanFile string
	// RunPlanFile is a plan whose entries the scan runs, skipping those its
	// done log lists as finished.
	RunPlanFile string
	// StoreEvents is where the scan writes the event of every request, as
	// JSON lines, for -replay.
	StoreEvents string
	// ReplayFile is a corpus written by -store-events whose events the
	// templates are run over, without sending requests.
	ReplayFile string
	// NoStrictSyntax disables strict syntax check on nuclei templates (allows custom key-value pairs).
	NoStrictSyntax bool
	// Verbose flag indicates whether to show verbose output or not
	Verbose        bool
	VerboseVerbose bool
	// ShowVarDump displays variable dump
	ShowVarDump bool
	// LogUnresolved enables per-request warnings when a request is skipped because
	// template variables could not be resolved. By default those skips are counted
	// and summarized once at the end of the scan instead of flooding the log.
	LogUnresolved bool
	// VarDumpLimit limits the number of characters displayed in var dump
	VarDumpLimit int
	// No-Color disables the colored output.
	NoColor bool
	// UpdateTemplates updates the templates installed at startup (also used by cloud to update datasources)
	UpdateTemplates bool
	// UpdateTemplatesChannel is the nuclei-templates update channel (stable or latest)
	UpdateTemplatesChannel string
	// JSON writes json line output to files
	JSONL bool
	// JSONRequests writes requests/responses for matches in JSON output
	// Deprecated: use OmitRawRequests instead as of now JSONRequests(include raw requests) is always true
	JSONRequests bool
	// OmitRawRequests omits requests/responses for matches in JSON output
	OmitRawRequests bool
	// HTTPStats enables http statistics tracking and display.
	HTTPStats bool
	// OmitTemplate omits encoded template from JSON output
	OmitTemplate bool
	// JSONExport is the file to export JSON output format to
	JSONExport string
	// JSONLExport is the file to export JSONL output format to
	JSONLExport string
	// CSVExport is the file to export CSV output format to
	CSVExport string
	// PDFExport is the file to export PDF output format to
	PDFExport string
	// Redact redacts given keys in
	Redact goflags.StringSlice
	// NoRedact disables the built-in redaction of credential headers in output
	NoRedact bool
	// EnableProgressBar enables progress bar
	EnableProgressBar bool
	// TemplateDisplay displays the template contents
	TemplateDisplay bool
	// TemplateList lists available templates
	TemplateList bool
	// TemplateList lists available tags
	TagList bool
	// HangMonitor enables nuclei hang monitoring
	HangMonitor bool
	// Stdin specifies whether stdin input was given to the process
	Stdin bool
	// StopAtFirstMatch stops processing template at first full match (this may break chained requests)
	StopAtFirstMatch bool

	// HoneypotDetection enables detection of potential honeypots based on match concentration.
	HoneypotDetection bool
	// HoneypotThreshold is the number of distinct template IDs required to flag a host as a potential honeypot.
	HoneypotThreshold int
	// SuppressHoneypotResults suppresses output writing for flagged honeypot hosts.
	SuppressHoneypotResults bool
	// Stream the input without sorting
	Stream bool
	// NoMeta disables display of metadata for the matches
	NoMeta bool
	// Timestamp enables display of timestamp for the matcher
	Timestamp bool
	// Project is used to avoid sending same HTTP request multiple times
	Project bool
	// NewTemplates only runs newly added templates from the repository
	NewTemplates bool
	// NewTemplatesWithVersion runs new templates added in specific version
	NewTemplatesWithVersion goflags.StringSlice
	// NoInteractsh disables use of interactsh server for interaction polling
	NoInteractsh bool
	// EnvironmentVariables enables support for environment variables
	EnvironmentVariables bool
	// MatcherStatus displays optional status for the failed matches as well
	MatcherStatus bool
	// ClientCertFile client certificate file (PEM-encoded) used for authenticating against scanned hosts
	ClientCertFile string
	// ClientKeyFile client key file (PEM-encoded) used for authenticating against scanned hosts
	ClientKeyFile string
	// ClientCAFile client certificate authority file (PEM-encoded) used for authenticating against scanned hosts
	ClientCAFile string
	// Deprecated: Use ZTLS library
	ZTLS bool
	// AllowLocalFileAccess allows local file access from templates payloads
	AllowLocalFileAccess bool
	// RestrictLocalNetworkAccess restricts local network access from templates requests
	RestrictLocalNetworkAccess bool
	// ShowMatchLine enables display of match line number
	ShowMatchLine bool
	// EnablePprof enables exposing pprof runtime information with a webserver.
	EnablePprof bool
	// StoreResponse stores received response to output directory
	StoreResponse bool
	// StoreResponseDir stores received response to custom directory
	StoreResponseDir string
	// DisableRedirects disables following redirects for http request module
	DisableRedirects bool
	// SNI custom hostname
	SNI string
	// InputFileMode specifies the mode of input file (jsonl, burp, openapi, swagger, etc)
	InputFileMode string
	// DialerKeepAlive sets the keep alive duration for network requests.
	DialerKeepAlive time.Duration
	// Interface to use for network scan
	Interface string
	// SourceIP sets custom source IP address for network requests
	SourceIP string
	// AttackType overrides template level attack-type configuration
	AttackType string
	// PayloadRandomOrder iterates payload combinations in a random order
	// instead of the sequential order of the payload sets
	PayloadRandomOrder bool
	// ResponseReadSize is the maximum size of response to read
	ResponseReadSize int
	// ResponseSaveSize is the maximum size of response to save
	ResponseSaveSize int
	// RequestSaveSize is the maximum request body kept in saved output and
	// debug dumps. Matchers see the full request. 0 keeps the whole body.
	RequestSaveSize int
	// MaxRequestBodyInFlight bounds request-body bytes in flight; 0 disables it.
	MaxRequestBodyInFlight int
	// Health Check
	HealthCheck bool
	// Time to wait between each input read operation before closing the stream
	InputReadTimeout time.Duration
	// Disable stdin for input processing
	DisableStdin bool
	// IncludeConditions is the list of conditions templates should match
	IncludeConditions goflags.StringSlice
	// Enable uncover engine
	Uncover bool
	// Uncover search query
	UncoverQuery goflags.StringSlice
	// Uncover search engine
	UncoverEngine goflags.StringSlice
	// Uncover search field
	UncoverField string
	// Uncover search limit
	UncoverLimit int
	// Uncover search delay
	UncoverRateLimit int
	// ScanAllIPs associated to a dns record
	ScanAllIPs bool
	// IPVersion to scan (4,6)
	IPVersion goflags.StringSlice
	// PublicTemplateDisableDownload disables downloading templates from the nuclei-templates public repository
	PublicTemplateDisableDownload bool
	// GitHub token used to clone/pull from private repos for custom templates
	GitHubToken string
	// GitHubTemplateRepo is the list of custom public/private templates GitHub repos
	GitHubTemplateRepo []string
	// GitHubTemplateDisableDownload disables downloading templates from custom GitHub repositories
	GitHubTemplateDisableDownload bool
	// GitLabServerURL is the gitlab server to use for custom templates
	GitLabServerURL string
	// GitLabToken used to clone/pull from private repos for custom templates
	GitLabToken string
	// GitLabTemplateRepositoryIDs is the comma-separated list of custom gitlab repositories IDs
	GitLabTemplateRepositoryIDs []int
	// GitLabTemplateDisableDownload disables downloading templates from custom GitLab repositories
	GitLabTemplateDisableDownload bool
	// AWS access profile from ~/.aws/credentials file for downloading templates from S3 bucket
	AwsProfile string
	// AWS access key for downloading templates from S3 bucket
	AwsAccessKey string
	// AWS secret key for downloading templates from S3 bucket
	AwsSecretKey string
	// AWS bucket name for downloading templates from S3 bucket
	AwsBucketName string
	// AWS Region name where AWS S3 bucket is located
	AwsRegion string
	// AwsTemplateDisableDownload disables downloading templates from AWS S3 buckets
	AwsTemplateDisableDownload bool
	// AzureContainerName for downloading templates from Azure Blob Storage. Example: templates
	AzureContainerName string
	// AzureTenantID for downloading templates from Azure Blob Storage. Example: 00000000-0000-0000-0000-000000000000
	AzureTenantID string
	// AzureClientID for downloading templates from Azure Blob Storage. Example: 00000000-0000-0000-0000-000000000000
	AzureClientID string
	// AzureClientSecret for downloading templates from Azure Blob Storage. Example: 00000000-0000-0000-0000-000000000000
	AzureClientSecret string
	// AzureServiceURL for downloading templates from Azure Blob Storage. Example: https://XXXXXXXXXX.blob.core.windows.net/
	AzureServiceURL string
	// AzureTemplateDisableDownload disables downloading templates from Azure Blob Storage
	AzureTemplateDisableDownload bool
	// Scan Strategy (auto,hosts-spray,templates-spray)
	ScanStrategy string
	// ExecutionOrder is the order templates are dispatched in: tiered (the
	// default, also when empty), which runs cheap fingerprinting before noisy
	// checks, or path, which runs them in template path order.
	ExecutionOrder string
	// Fuzzing Type overrides template level fuzzing-type configuration
	FuzzingType string
	// Fuzzing Mode overrides template level fuzzing-mode configuration
	FuzzingMode string
	// TlsImpersonate enables TLS impersonation
	TlsImpersonate bool
	// DisplayFuzzPoints enables display of fuzz points for fuzzing
	DisplayFuzzPoints bool
	// FuzzAggressionLevel is the level of fuzzing aggression (low, medium, high.)
	FuzzAggressionLevel string
	// FuzzParamFrequency is the frequency of fuzzing parameters
	FuzzParamFrequency int
	// CodeTemplateSignaturePublicKey is the custom public key used to verify the template signature (algorithm is automatically inferred from the length)
	CodeTemplateSignaturePublicKey string
	// CodeTemplateSignatureAlgorithm specifies the sign algorithm (rsa, ecdsa)
	CodeTemplateSignatureAlgorithm string
	// SignTemplates enables signing of templates
	SignTemplates bool
	// EnableCodeTemplates enables code templates
	EnableCodeTemplates bool
	// DisableUnsignedTemplates disables processing of unsigned templates
	DisableUnsignedTemplates bool
	// EnableSelfContainedTemplates enables processing of self-contained templates
	EnableSelfContainedTemplates bool
	// EnableGlobalMatchersTemplates enables processing of global-matchers templates
	EnableGlobalMatchersTemplates bool
	// EnableFileTemplates enables file templates
	EnableFileTemplates bool
	// EnableLLM enables llm matchers and extractors (semantic matching)
	EnableLLM bool
	// LLMProvider selects a preset endpoint for llm matching
	LLMProvider string
	// LLMBaseURL is any OpenAI-compatible endpoint for llm matching, local included
	LLMBaseURL string
	// LLMModel is the model used for llm matching
	LLMModel string
	// LLMTimeout bounds a single llm call, in seconds
	LLMTimeout int
	// LLMMaxCalls caps llm calls for the whole scan (0 = unlimited)
	LLMMaxCalls int
	// LLMConcurrency caps in-flight llm calls
	LLMConcurrency int
	// LLMCache enables caching of llm responses within a scan
	LLMCache bool
	// Disables cloud upload
	EnableCloudUpload bool
	// ScanID is the scan ID to use for cloud upload
	ScanID string
	// ScanName is the name of the scan to be uploaded
	ScanName string
	// ScanUploadFile is the jsonl file to upload scan results to cloud
	ScanUploadFile string
	// TeamID is the team ID to use for cloud upload
	TeamID string
	// JsConcurrency is the number of concurrent js routines to run
	JsConcurrency int
	// SecretsFile is file containing secrets for nuclei
	SecretsFile goflags.StringSlice
	// PreFetchSecrets is ignored: secrets are always prefetched before the scan starts.
	PreFetchSecrets bool
	// AuthLoginURL is the login page URL for turnkey auto-login (template-free
	// authenticated scanning). When set, nuclei detects the login form, submits
	// the credentials and applies the captured session to the scan.
	AuthLoginURL string
	// AuthUsername / AuthPassword are the credentials submitted to AuthLoginURL.
	AuthUsername string
	AuthPassword string
	// AuthUsernameField / AuthPasswordField optionally override the detected
	// login form field names.
	AuthUsernameField string
	AuthPasswordField string
	// AuthHeadless drives the auto-login through a real browser (for JS-rendered
	// / SPA / multi-step login pages).
	AuthHeadless bool
	// AuthRecording is a path to a Chrome DevTools Recorder / @puppeteer/replay
	// JSON export of a login, replayed headless to acquire the session (implies
	// a headless auto-login).
	AuthRecording string
	// AuthCapture launches a visible browser at -auth-login-url for a one-time
	// manual login; the resulting session (cookies/token) is captured and used
	// for the scan. There is no automated re-authentication.
	AuthCapture bool
	// AuthReauthStatusCodes is a comma-separated list of HTTP status codes that
	// signal an expired session (e.g. "401,403"); when a scan response matches,
	// the auto-login is re-run before the next request. Empty disables it.
	AuthReauthStatusCodes string
	// AuthRefreshInterval, when set (e.g. "15m"), proactively re-runs the
	// auto-login once the captured session is older than the interval.
	AuthRefreshInterval string
	// FormatUseRequiredOnly only uses required fields when generating requests
	FormatUseRequiredOnly bool
	// SkipFormatValidation is used to skip format validation
	SkipFormatValidation bool
	// VarsTextTemplating is used to inject variables into yaml input files
	VarsTextTemplating bool
	// VarsFilePaths is  used to inject variables into yaml input files from a file
	VarsFilePaths goflags.StringSlice
	// PayloadConcurrency is the number of concurrent payloads to run per template
	PayloadConcurrency int
	// ProbeConcurrency is the number of concurrent http probes to run with httpx
	ProbeConcurrency int
	// TemplateLoadingConcurrency is the number of concurrent template loading operations
	TemplateLoadingConcurrency int
	// Dast only runs DAST templates
	DAST bool
	// DASTServer is the flag to start nuclei as a DAST server
	DASTServer bool
	// DASTServerToken is the token optional for the dast server
	DASTServerToken string
	// DASTServerAddress is the address for the dast server
	DASTServerAddress string
	// DASTReport enables dast report server & final report generation
	DASTReport bool
	// DASTProxy is the flag to start nuclei as an intercepting dast proxy
	DASTProxy bool
	// DASTProxyAddress is the listen address for the dast proxy
	DASTProxyAddress string
	// DASTProxyAuth is the user:pass credential pair required by the dast proxy
	DASTProxyAuth string
	// Scope contains a list of regexes for in-scope URLS
	Scope goflags.StringSlice
	// OutOfScope contains a list of regexes for out-scope URLS
	OutOfScope goflags.StringSlice
	// HttpApiEndpoint is the experimental http api endpoint
	HttpApiEndpoint string
	// InlineTargetsList holds inline multiline target list from a template profile
	InlineTargetsList string `yaml:"targets-inline,omitempty"`
	// ListTemplateProfiles lists all available template profiles
	ListTemplateProfiles bool
	// LoadHelperFileFunction is a function that will be used to execute LoadHelperFile.
	// If none is provided, then the default implementation will be used.
	LoadHelperFileFunction LoadHelperFileFunction
	// Logger is the gologger instance for this optionset
	Logger *gologger.Logger
	// NoCacheTemplates disables caching of templates
	DoNotCacheTemplates bool
	// Unique identifier of the execution session
	ExecutionId string
	// Parser is a cached parser for the template store
	Parser any
	// timeouts contains various types of timeouts used in nuclei
	// these timeouts are derived from dial-timeout (-timeout) with known multipliers
	// This is internally managed and does not need to be set by user by explicitly setting
	// this overrides the default/derived one
	timeouts *Timeouts
	// m is a mutex to protect timeouts from concurrent access
	m sync.Mutex
	// templateThreadsProvider is private so Options remains safe for integrations
	// that serialize its exported configuration fields.
	templateThreadsProvider func() int
	// templateThreadAcquire and templateThreadRelease optionally enforce a
	// concurrency budget shared by multiple embedded Nuclei engines.
	templateThreadAcquire func(context.Context) error
	templateThreadRelease func()
}

// SetTemplateThreadsProvider configures a dynamic template concurrency source.
// The provider is consulted while an execution schedules templates, allowing an
// embedding application to redistribute a fixed concurrency budget as peer
// executions start and finish. It must be safe for concurrent use.
func (options *Options) SetTemplateThreadsProvider(provider func() int) {
	options.templateThreadsProvider = provider
}

// CurrentTemplateThreads returns the dynamic template concurrency when the
// configured provider returns a positive value, or TemplateThreads otherwise.
func (options *Options) CurrentTemplateThreads() int {
	if options.templateThreadsProvider != nil {
		if current := options.templateThreadsProvider(); current > 0 {
			return current
		}
	}
	return options.TemplateThreads
}

// SetTemplateThreadsLimiter configures an optional concurrency limiter shared
// by embedding applications across multiple Nuclei engines. A successful
// acquire must have a matching release. Both callbacks must be concurrency-safe.
func (options *Options) SetTemplateThreadsLimiter(acquire func(context.Context) error, release func()) {
	if acquire == nil || release == nil {
		options.templateThreadAcquire = nil
		options.templateThreadRelease = nil
		return
	}
	options.templateThreadAcquire = acquire
	options.templateThreadRelease = release
}

// AcquireTemplateThread reserves one shared template-execution slot.
func (options *Options) AcquireTemplateThread(ctx context.Context) error {
	if options.templateThreadAcquire == nil {
		return nil
	}
	return options.templateThreadAcquire(ctx)
}

// ReleaseTemplateThread releases one shared template-execution slot.
func (options *Options) ReleaseTemplateThread() {
	if options.templateThreadRelease != nil {
		options.templateThreadRelease()
	}
}

// Copy returns a copy of the options.
func (options *Options) Copy() *Options {
	optCopy := &Options{
		Tags:                           options.Tags,
		ExcludeTags:                    options.ExcludeTags,
		Workflows:                      options.Workflows,
		WorkflowURLs:                   options.WorkflowURLs,
		Templates:                      options.Templates,
		TemplateURLs:                   options.TemplateURLs,
		AITemplatePrompt:               options.AITemplatePrompt,
		RemoteTemplateDomainList:       options.RemoteTemplateDomainList,
		ExcludedTemplates:              options.ExcludedTemplates,
		ExcludeMatchers:                options.ExcludeMatchers,
		CustomHeaders:                  options.CustomHeaders,
		Vars:                           options.Vars,
		Severities:                     options.Severities,
		ExcludeSeverities:              options.ExcludeSeverities,
		Authors:                        options.Authors,
		Protocols:                      options.Protocols,
		ExcludeProtocols:               options.ExcludeProtocols,
		IncludeTags:                    options.IncludeTags,
		IncludeTemplates:               options.IncludeTemplates,
		IncludeIds:                     options.IncludeIds,
		ExcludeIds:                     options.ExcludeIds,
		InternalResolversList:          options.InternalResolversList,
		ProjectPath:                    options.ProjectPath,
		InteractshURL:                  options.InteractshURL,
		InteractshToken:                options.InteractshToken,
		InteractshCorrelationID:        options.InteractshCorrelationID,
		InteractshDomain:               options.InteractshDomain,
		InteractshFeed:                 options.InteractshFeed,
		Targets:                        options.Targets,
		ExcludeTargets:                 options.ExcludeTargets,
		TargetsFilePath:                options.TargetsFilePath,
		Resume:                         options.Resume,
		Output:                         options.Output,
		ProxyInternal:                  options.ProxyInternal,
		ReplayProxy:                    options.ReplayProxy,
		ListDslSignatures:              options.ListDslSignatures,
		Proxy:                          options.Proxy,
		AliveHttpProxy:                 options.AliveHttpProxy,
		AliveSocksProxy:                options.AliveSocksProxy,
		NewTemplatesDirectory:          options.NewTemplatesDirectory,
		TraceLogFile:                   options.TraceLogFile,
		ErrorLogFile:                   options.ErrorLogFile,
		ReportingDB:                    options.ReportingDB,
		ReportingConfig:                options.ReportingConfig,
		MarkdownExportDirectory:        options.MarkdownExportDirectory,
		MarkdownExportSortMode:         options.MarkdownExportSortMode,
		SarifExport:                    options.SarifExport,
		ResolversFile:                  options.ResolversFile,
		StatsInterval:                  options.StatsInterval,
		MetricsPort:                    options.MetricsPort,
		MaxHostError:                   options.MaxHostError,
		TrackError:                     options.TrackError,
		NoHostErrors:                   options.NoHostErrors,
		BulkSize:                       options.BulkSize,
		TemplateThreads:                options.TemplateThreads,
		TemplateThreadsAuto:            options.TemplateThreadsAuto,
		CDPEndpoint:                    options.CDPEndpoint,
		HostBackoff:                    options.HostBackoff,
		HostBackoffMax:                 options.HostBackoffMax,
		MaxURLsPerPattern:              options.MaxURLsPerPattern,
		DisableURLNormalization:        options.DisableURLNormalization,
		EnableLLM:                      options.EnableLLM,
		LLMProvider:                    options.LLMProvider,
		LLMBaseURL:                     options.LLMBaseURL,
		LLMModel:                       options.LLMModel,
		LLMTimeout:                     options.LLMTimeout,
		LLMMaxCalls:                    options.LLMMaxCalls,
		LLMConcurrency:                 options.LLMConcurrency,
		LLMCache:                       options.LLMCache,
		VarsTextTemplating:             options.VarsTextTemplating,
		VarsFilePaths:                  options.VarsFilePaths,
		TemplateLoadingConcurrency:     options.TemplateLoadingConcurrency,
		templateThreadsProvider:        options.templateThreadsProvider,
		templateThreadAcquire:          options.templateThreadAcquire,
		templateThreadRelease:          options.templateThreadRelease,
		HeadlessBulkSize:               options.HeadlessBulkSize,
		HeadlessTemplateThreads:        options.HeadlessTemplateThreads,
		Timeout:                        options.Timeout,
		Retries:                        options.Retries,
		RateLimit:                      options.RateLimit,
		RateLimitDuration:              options.RateLimitDuration,
		RateLimitMinute:                options.RateLimitMinute,
		PageTimeout:                    options.PageTimeout,
		InteractionsCacheSize:          options.InteractionsCacheSize,
		InteractionsPollDuration:       options.InteractionsPollDuration,
		InteractionsEviction:           options.InteractionsEviction,
		InteractionsCoolDownPeriod:     options.InteractionsCoolDownPeriod,
		MaxRedirects:                   options.MaxRedirects,
		FollowRedirects:                options.FollowRedirects,
		FollowHostRedirects:            options.FollowHostRedirects,
		OfflineHTTP:                    options.OfflineHTTP,
		ForceAttemptHTTP2:              options.ForceAttemptHTTP2,
		StatsJSON:                      options.StatsJSON,
		Headless:                       options.Headless,
		ShowBrowser:                    options.ShowBrowser,
		HeadlessOptionalArguments:      options.HeadlessOptionalArguments,
		DisableClustering:              options.DisableClustering,
		UseInstalledChrome:             options.UseInstalledChrome,
		SystemResolvers:                options.SystemResolvers,
		ShowActions:                    options.ShowActions,
		Metrics:                        options.Metrics,
		Debug:                          options.Debug,
		DebugRequests:                  options.DebugRequests,
		DebugResponse:                  options.DebugResponse,
		DisableHTTPProbe:               options.DisableHTTPProbe,
		PreflightPortScan:              options.PreflightPortScan,
		PerHostRateLimit:               options.PerHostRateLimit,
		PerHostRateLimitPoolSize:       options.PerHostRateLimitPoolSize,
		EnableHTTPCache:                options.EnableHTTPCache,
		AutoCalibrate:                  options.AutoCalibrate,
		LeaveDefaultPorts:              options.LeaveDefaultPorts,
		AutomaticScan:                  options.AutomaticScan,
		AutoTech:                       options.AutoTech,
		Silent:                         options.Silent,
		Validate:                       options.Validate,
		PlanFile:                       options.PlanFile,
		RunPlanFile:                    options.RunPlanFile,
		StoreEvents:                    options.StoreEvents,
		ReplayFile:                     options.ReplayFile,
		NoStrictSyntax:                 options.NoStrictSyntax,
		Verbose:                        options.Verbose,
		VerboseVerbose:                 options.VerboseVerbose,
		ShowVarDump:                    options.ShowVarDump,
		LogUnresolved:                  options.LogUnresolved,
		VarDumpLimit:                   options.VarDumpLimit,
		NoColor:                        options.NoColor,
		UpdateTemplates:                options.UpdateTemplates,
		UpdateTemplatesChannel:         options.UpdateTemplatesChannel,
		JSONL:                          options.JSONL,
		JSONRequests:                   options.JSONRequests,
		OmitRawRequests:                options.OmitRawRequests,
		HTTPStats:                      options.HTTPStats,
		OmitTemplate:                   options.OmitTemplate,
		JSONExport:                     options.JSONExport,
		JSONLExport:                    options.JSONLExport,
		CSVExport:                      options.CSVExport,
		PDFExport:                      options.PDFExport,
		Redact:                         options.Redact,
		NoRedact:                       options.NoRedact,
		EnableProgressBar:              options.EnableProgressBar,
		TemplateDisplay:                options.TemplateDisplay,
		TemplateList:                   options.TemplateList,
		TagList:                        options.TagList,
		HangMonitor:                    options.HangMonitor,
		Stdin:                          options.Stdin,
		DisableServicePlacement:        options.DisableServicePlacement,
		DisableAdaptiveConcurrency:     options.DisableAdaptiveConcurrency,
		StopAtFirstMatch:               options.StopAtFirstMatch,
		HoneypotDetection:              options.HoneypotDetection,
		HoneypotThreshold:              options.HoneypotThreshold,
		SuppressHoneypotResults:        options.SuppressHoneypotResults,
		Stream:                         options.Stream,
		NoMeta:                         options.NoMeta,
		Timestamp:                      options.Timestamp,
		Project:                        options.Project,
		NewTemplates:                   options.NewTemplates,
		NewTemplatesWithVersion:        options.NewTemplatesWithVersion,
		NoInteractsh:                   options.NoInteractsh,
		EnvironmentVariables:           options.EnvironmentVariables,
		MatcherStatus:                  options.MatcherStatus,
		ClientCertFile:                 options.ClientCertFile,
		ClientKeyFile:                  options.ClientKeyFile,
		ClientCAFile:                   options.ClientCAFile,
		ZTLS:                           options.ZTLS,
		AllowLocalFileAccess:           options.AllowLocalFileAccess,
		RestrictLocalNetworkAccess:     options.RestrictLocalNetworkAccess,
		ShowMatchLine:                  options.ShowMatchLine,
		EnablePprof:                    options.EnablePprof,
		StoreResponse:                  options.StoreResponse,
		StoreResponseDir:               options.StoreResponseDir,
		DisableRedirects:               options.DisableRedirects,
		SNI:                            options.SNI,
		InputFileMode:                  options.InputFileMode,
		DialerKeepAlive:                options.DialerKeepAlive,
		Interface:                      options.Interface,
		SourceIP:                       options.SourceIP,
		AttackType:                     options.AttackType,
		PayloadRandomOrder:             options.PayloadRandomOrder,
		ResponseReadSize:               options.ResponseReadSize,
		ResponseSaveSize:               options.ResponseSaveSize,
		RequestSaveSize:                options.RequestSaveSize,
		MaxRequestBodyInFlight:         options.MaxRequestBodyInFlight,
		HealthCheck:                    options.HealthCheck,
		InputReadTimeout:               options.InputReadTimeout,
		DisableStdin:                   options.DisableStdin,
		IncludeConditions:              options.IncludeConditions,
		Uncover:                        options.Uncover,
		UncoverQuery:                   options.UncoverQuery,
		UncoverEngine:                  options.UncoverEngine,
		UncoverField:                   options.UncoverField,
		UncoverLimit:                   options.UncoverLimit,
		UncoverRateLimit:               options.UncoverRateLimit,
		ScanAllIPs:                     options.ScanAllIPs,
		IPVersion:                      options.IPVersion,
		PublicTemplateDisableDownload:  options.PublicTemplateDisableDownload,
		GitHubToken:                    options.GitHubToken,
		GitHubTemplateRepo:             options.GitHubTemplateRepo,
		GitHubTemplateDisableDownload:  options.GitHubTemplateDisableDownload,
		GitLabServerURL:                options.GitLabServerURL,
		GitLabToken:                    options.GitLabToken,
		GitLabTemplateRepositoryIDs:    options.GitLabTemplateRepositoryIDs,
		GitLabTemplateDisableDownload:  options.GitLabTemplateDisableDownload,
		AwsProfile:                     options.AwsProfile,
		AwsAccessKey:                   options.AwsAccessKey,
		AwsSecretKey:                   options.AwsSecretKey,
		AwsBucketName:                  options.AwsBucketName,
		AwsRegion:                      options.AwsRegion,
		AwsTemplateDisableDownload:     options.AwsTemplateDisableDownload,
		AzureContainerName:             options.AzureContainerName,
		AzureTenantID:                  options.AzureTenantID,
		AzureClientID:                  options.AzureClientID,
		AzureClientSecret:              options.AzureClientSecret,
		AzureServiceURL:                options.AzureServiceURL,
		AzureTemplateDisableDownload:   options.AzureTemplateDisableDownload,
		ScanStrategy:                   options.ScanStrategy,
		ExecutionOrder:                 options.ExecutionOrder,
		FuzzingType:                    options.FuzzingType,
		FuzzingMode:                    options.FuzzingMode,
		TlsImpersonate:                 options.TlsImpersonate,
		DisplayFuzzPoints:              options.DisplayFuzzPoints,
		FuzzAggressionLevel:            options.FuzzAggressionLevel,
		FuzzParamFrequency:             options.FuzzParamFrequency,
		CodeTemplateSignaturePublicKey: options.CodeTemplateSignaturePublicKey,
		CodeTemplateSignatureAlgorithm: options.CodeTemplateSignatureAlgorithm,
		SignTemplates:                  options.SignTemplates,
		EnableCodeTemplates:            options.EnableCodeTemplates,
		DisableUnsignedTemplates:       options.DisableUnsignedTemplates,
		EnableSelfContainedTemplates:   options.EnableSelfContainedTemplates,
		EnableGlobalMatchersTemplates:  options.EnableGlobalMatchersTemplates,
		EnableFileTemplates:            options.EnableFileTemplates,
		EnableCloudUpload:              options.EnableCloudUpload,
		ScanID:                         options.ScanID,
		ScanName:                       options.ScanName,
		ScanUploadFile:                 options.ScanUploadFile,
		TeamID:                         options.TeamID,
		JsConcurrency:                  options.JsConcurrency,
		SecretsFile:                    options.SecretsFile,
		PreFetchSecrets:                options.PreFetchSecrets,
		AuthLoginURL:                   options.AuthLoginURL,
		AuthUsername:                   options.AuthUsername,
		AuthPassword:                   options.AuthPassword,
		AuthUsernameField:              options.AuthUsernameField,
		AuthPasswordField:              options.AuthPasswordField,
		AuthHeadless:                   options.AuthHeadless,
		AuthRecording:                  options.AuthRecording,
		AuthCapture:                    options.AuthCapture,
		AuthReauthStatusCodes:          options.AuthReauthStatusCodes,
		AuthRefreshInterval:            options.AuthRefreshInterval,
		FormatUseRequiredOnly:          options.FormatUseRequiredOnly,
		SkipFormatValidation:           options.SkipFormatValidation,
		PayloadConcurrency:             options.PayloadConcurrency,
		ProbeConcurrency:               options.ProbeConcurrency,
		DAST:                           options.DAST,
		DASTServer:                     options.DASTServer,
		DASTServerToken:                options.DASTServerToken,
		DASTServerAddress:              options.DASTServerAddress,
		DASTReport:                     options.DASTReport,
		DASTProxy:                      options.DASTProxy,
		DASTProxyAddress:               options.DASTProxyAddress,
		DASTProxyAuth:                  options.DASTProxyAuth,
		Scope:                          options.Scope,
		OutOfScope:                     options.OutOfScope,
		HttpApiEndpoint:                options.HttpApiEndpoint,
		InlineTargetsList:              options.InlineTargetsList,
		ListTemplateProfiles:           options.ListTemplateProfiles,
		LoadHelperFileFunction:         options.LoadHelperFileFunction,
		Logger:                         options.Logger,
		DoNotCacheTemplates:            options.DoNotCacheTemplates,
		ExecutionId:                    options.ExecutionId,
		Parser:                         options.Parser,
	}
	optCopy.SetTimeouts(options.timeouts)
	return optCopy
}

// SetTimeouts sets the timeout variants to use for the executor
func (opts *Options) SetTimeouts(t *Timeouts) {
	opts.timeouts = t
}

// GetTimeouts returns the timeout variants to use for the executor
func (eo *Options) GetTimeouts() *Timeouts {
	eo.m.Lock()
	defer eo.m.Unlock()
	if eo.timeouts != nil {
		// redundant but apply to avoid any potential issues
		eo.timeouts.ApplyDefaults()
		return eo.timeouts
	}
	// set timeout variant value
	eo.timeouts = NewTimeoutVariant(eo.Timeout)
	eo.timeouts.ApplyDefaults()
	return eo.timeouts
}

// Timeouts is a struct that contains all the timeout variants for nuclei
// dialer timeout is used to derive other timeouts
type Timeouts struct {
	// DialTimeout for fastdialer (default 10s)
	DialTimeout time.Duration
	// Tcp(Network Protocol) Read From Connection Timeout (default 5s)
	TcpReadTimeout time.Duration
	// Http Response Header Timeout (default 10s)
	// this timeout prevents infinite hangs started by server if any
	// this is temporarily overridden when using @timeout request annotation
	HttpResponseHeaderTimeout time.Duration
	// HttpTimeout for http client (default -> 3 x dial-timeout = 30s)
	HttpTimeout time.Duration
	// JsCompilerExec timeout/deadline (default -> 2 x dial-timeout = 20s)
	JsCompilerExecutionTimeout time.Duration
	// CodeExecutionTimeout for code execution (default -> 3 x dial-timeout = 30s)
	CodeExecutionTimeout time.Duration
}

// NewTimeoutVariant creates a new timeout variant with the given dial timeout in seconds
func NewTimeoutVariant(dialTimeoutSec int) *Timeouts {
	tv := &Timeouts{
		DialTimeout: time.Duration(dialTimeoutSec) * time.Second,
	}
	tv.ApplyDefaults()
	return tv
}

// ApplyDefaults applies default values to timeout variants when missing
func (tv *Timeouts) ApplyDefaults() {
	if tv.DialTimeout == 0 {
		tv.DialTimeout = 10 * time.Second
	}
	if tv.TcpReadTimeout == 0 {
		tv.TcpReadTimeout = 5 * time.Second
	}
	if tv.HttpTimeout == 0 {
		tv.HttpTimeout = 3 * tv.DialTimeout
	}
	if tv.HttpResponseHeaderTimeout < tv.HttpTimeout {
		tv.HttpResponseHeaderTimeout = tv.HttpTimeout
	}
	if tv.JsCompilerExecutionTimeout == 0 {
		tv.JsCompilerExecutionTimeout = 2 * tv.DialTimeout
	}
	if tv.CodeExecutionTimeout == 0 {
		tv.CodeExecutionTimeout = 3 * tv.DialTimeout
	}
}

// ShouldLoadResume resume file
func (options *Options) ShouldLoadResume() bool {
	return options.Resume != "" && fileutil.FileExists(options.Resume)
}

// ShouldSaveResume file
func (options *Options) ShouldSaveResume() bool {
	return true
}

// ShouldFollowHTTPRedirects determines if http redirects should be followed
func (options *Options) ShouldFollowHTTPRedirects() bool {
	return options.FollowRedirects || options.FollowHostRedirects
}

// HasClientCertificates determines if any client certificate was specified
func (options *Options) HasClientCertificates() bool {
	return options.ClientCertFile != "" || options.ClientCAFile != "" || options.ClientKeyFile != ""
}

// AdaptiveTemplateThreads is the template concurrency used when adaptive
// concurrency is on and -c was not set. Each endpoint's own limit then decides
// what the target receives, so more ready templates only keep endpoints busy.
// Without the endpoint limit this value overloads slow targets and loses
// findings, so it applies only while adaptive concurrency is on.
const AdaptiveTemplateThreads = 100

// DefaultTemplateThreads is the template concurrency without adaptive
// concurrency.
const DefaultTemplateThreads = 25

// ResolveTemplateThreads fills in -c when it was not set (0). Any explicit
// value is kept. Without adaptive concurrency the historical default applies,
// because a higher value overloads slow targets and loses findings.
func (options *Options) ResolveTemplateThreads() {
	if options.TemplateThreads > 0 {
		return
	}
	options.TemplateThreadsAuto = true
	options.TemplateThreads = DefaultTemplateThreads
	if !options.DisableAdaptiveConcurrency {
		options.TemplateThreads = AdaptiveTemplateThreads
	}
}

// DefaultOptions returns default options for nuclei
func DefaultOptions() *Options {
	return &Options{
		RateLimit:                  150,
		RateLimitDuration:          time.Second,
		BulkSize:                   25,
		TemplateThreads:            25,
		HeadlessBulkSize:           10,
		PayloadConcurrency:         25,
		HeadlessTemplateThreads:    10,
		ProbeConcurrency:           50,
		TemplateLoadingConcurrency: DefaultTemplateLoadingConcurrency,
		Timeout:                    5,
		Retries:                    1,
		MaxHostError:               30,
		ResponseReadSize:           10 * unitutils.Mega,
		ResponseSaveSize:           unitutils.Mega,
		RequestSaveSize:            32 * unitutils.Kilo,
		ExecutionId:                xid.New().String(),
		Logger:                     newDefaultLogger(),
	}
}

// newDefaultLogger returns a logger that writes like gologger's default one.
// Its level stays at the zero value, so it prints nothing until a caller raises
// it, as the SDK does for its verbosity options. A bare gologger.Logger has no
// formatter or writer and panics on the first message once its level is raised.
func newDefaultLogger() *gologger.Logger {
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(writer.NewCLI())
	return logger
}

func (options *Options) ShouldUseHostError() bool {
	return options.MaxHostError > 0 && !options.NoHostErrors
}

func (options *Options) ParseHeadlessOptionalArguments() map[string]string {
	optionalArguments := make(map[string]string)
	for _, v := range options.HeadlessOptionalArguments {
		if argParts := strings.SplitN(v, "=", 2); len(argParts) >= 2 {
			key := strings.TrimSpace(argParts[0])
			value := strings.TrimSpace(argParts[1])
			if key != "" && value != "" {
				optionalArguments[key] = value
			}
		}
	}
	return optionalArguments
}

// LoadHelperFile loads a helper file needed for the template.
//
// If LoadHelperFileFunction is set, then that function will be used.
// Otherwise, the default implementation will be used, which respects the sandbox rules and only loads files from allowed directories.
func (options *Options) LoadHelperFile(helperFile, templatePath string, catalog catalog.Catalog) (io.ReadCloser, error) {
	if options.LoadHelperFileFunction != nil {
		return options.LoadHelperFileFunction(helperFile, templatePath, catalog)
	}
	return options.defaultLoadHelperFile(helperFile, templatePath, catalog)
}

// defaultLoadHelperFile loads a helper file needed for the template
// this respects the sandbox rules and only loads files from
// allowed directories
func (options *Options) defaultLoadHelperFile(helperFile, templatePath string, catalog catalog.Catalog) (io.ReadCloser, error) {
	if !options.AllowLocalFileAccess {
		// if global file access is disabled try loading with restrictions
		absPath, err := options.GetValidAbsPath(helperFile, templatePath)
		if err != nil {
			return nil, err
		}
		// reject hard-linked regular files, whose inode can alias content
		// outside the allowed directory.
		if filepathutil.IsHardLinkedRegularFile(absPath) {
			return nil, errkit.Newf("access to helper file %v denied (hard link)", helperFile)
		}
		helperFile = absPath
	}
	info, err := os.Stat(helperFile)
	if err != nil {
		return nil, errkit.Wrapf(err, "could not stat file %v", helperFile)
	}
	if !info.Mode().IsRegular() {
		return nil, errkit.Newf("helper file %v is not a regular file", helperFile)
	}
	f, err := os.Open(helperFile)
	if err != nil {
		return nil, errkit.Wrapf(err, "could not open file %v", helperFile)
	}
	return f, nil
}

// GetValidAbsPath returns absolute path of helper file if it is allowed to be loaded
// this respects the sandbox rules and only loads files from allowed directories
func (o *Options) GetValidAbsPath(helperFilePath, templatePath string) (string, error) {
	// Conditions to allow helper file
	// 1. If helper file is present in nuclei-templates directory
	// 2. If helper file and template file are in same directory given that its not root directory

	// resolve and clean helper file path
	// ResolveNClean uses a custom base path instead of CWD
	resolvedPath, err := fileutil.ResolveNClean(helperFilePath, config.DefaultConfig.GetTemplateDir())
	if err == nil {
		// As per rule 1, if helper file is present in nuclei-templates directory, allow it
		if filepathutil.IsPathWithinDirectory(resolvedPath, config.DefaultConfig.GetTemplateDir()) {
			return resolvedPath, nil
		}
	}

	// templatePath must be absolute for the rule-2 sandbox checks below.
	cleanedTemplatePath, err := fileutil.CleanPath(templatePath)
	if err != nil {
		return "", errkit.Wrapf(err, "could not clean template path %v", templatePath)
	}

	// Resolve relative helper paths against the template's own directory
	// rather than the process CWD. fileutil.CleanPath on a relative path
	// uses os.Getwd(), which silently turns a helper reference like
	// "payloads.txt" into "<cwd>/payloads.txt"; that disagrees with how
	// templates expect helpers to be looked up (relative to the template
	// file itself) and makes rule 2 effectively unreachable unless the
	// process happens to be running from the template's directory.
	cleanedHelperPath := helperFilePath
	if !filepath.IsAbs(cleanedHelperPath) {
		cleanedHelperPath = filepath.Join(filepath.Dir(cleanedTemplatePath), cleanedHelperPath)
	}
	cleanedHelperPath, err = fileutil.CleanPath(cleanedHelperPath)
	if err != nil {
		return "", errkit.Wrapf(err, "could not clean helper file path %v", helperFilePath)
	}

	// As per rule 2, if template and helper file exist in same directory or helper file existed in any child dir of template dir
	// and both of them are present in user home directory, allow it.
	// The case where the template's own directory is the home directory root is
	// refused so it does not expand the allowed directory to the whole home dir.
	templateDir := filepath.Dir(cleanedTemplatePath)
	if isHomeDir(cleanedHelperPath) && isHomeDir(cleanedTemplatePath) && !isHomeDirRoot(templateDir) && filepathutil.IsPathWithinDirectory(cleanedHelperPath, templateDir) {
		return cleanedHelperPath, nil
	}

	// all other cases are denied
	return "", errkit.Newf("access to helper file %v denied", helperFilePath)
}

// SetExecutionID sets the execution ID for the options
func (options *Options) SetExecutionID(id string) {
	options.m.Lock()
	defer options.m.Unlock()
	options.ExecutionId = id
}

// GetExecutionID gets the execution ID for the options
func (options *Options) GetExecutionID() string {
	options.m.Lock()
	defer options.m.Unlock()
	return options.ExecutionId
}

// isHomeDir checks if given is home directory
func isHomeDir(path string) bool {
	homeDir := folderutil.HomeDirOrDefault("")
	if homeDir == "" {
		return false
	}
	return filepathutil.IsPathWithinDirectory(path, homeDir)
}

// isHomeDirRoot reports whether path resolves to the user's home directory root
// itself (as opposed to a subdirectory of it).
func isHomeDirRoot(path string) bool {
	homeDir := folderutil.HomeDirOrDefault("")
	if homeDir == "" || path == "" {
		return false
	}
	absHome, err := filepath.Abs(homeDir)
	if err != nil {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(absPath); err == nil {
		absPath = resolved
	}
	if resolved, err := filepath.EvalSymlinks(absHome); err == nil {
		absHome = resolved
	}
	return filepath.Clean(absPath) == filepath.Clean(absHome)
}
