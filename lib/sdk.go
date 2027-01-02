package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/internal/pdcp"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	metadataindex "github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	providerTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
)

// PDCPUploadError is returned by UploadError when results were not uploaded to
// PDCP. StatusCode tells why the server refused them, such as 401 for an
// invalid API key.
type PDCPUploadError = pdcp.UploadError

// NucleiSDKOptions contains options for nuclei SDK
type NucleiSDKOptions func(e *NucleiEngine) error

var (
	// ErrNotImplemented is returned when a feature is not implemented
	ErrNotImplemented = errkit.New("Not implemented")
	// ErrNoTemplatesAvailable is returned when no templates are available to execute
	ErrNoTemplatesAvailable = errkit.New("No templates available")
	// ErrNoTargetsAvailable is returned when no targets are available to scan
	ErrNoTargetsAvailable = errkit.New("No targets available")
	// ErrOptionsNotSupported is returned when an option is not supported in thread safe mode
	ErrOptionsNotSupported = errkit.New("Option not supported in thread safe mode")
)

type engineMode uint

const (
	singleInstance engineMode = iota
	threadSafe
)

// NucleiEngine is the Engine/Client for nuclei which
// runs scans using templates and returns results
type NucleiEngine struct {
	// user options
	resultCallbacks []func(event *output.ResultEvent)
	// callCallbacks holds the callbacks of the latest ExecuteCallbackWithCtx
	// call. They stay registered after it returns, so late OOB matches collected
	// before Close still reach the caller, until the next call replaces them.
	callCallbacks               []func(event *output.ResultEvent)
	callCallbacksMu             sync.RWMutex
	onFailureCallback           func(event *output.InternalEvent)
	disableTemplatesAutoUpgrade bool
	enableStats                 bool
	onUpdateAvailableCallback   func(newVersion string)

	// ready-status fields
	templatesLoaded bool

	// unexported core fields
	ctx              context.Context
	interactshClient interactsh.IClient
	catalog          catalog.Catalog
	rateLimiter      *ratelimit.Limiter
	store            *loader.Store
	httpxClient      providerTypes.InputLivenessProbe
	inputProvider    provider.InputProvider
	engine           *core.Engine
	mode             engineMode
	browserInstance  *engine.Browser
	httpClient       *retryablehttp.Client
	parser           *templates.Parser
	compiledParser   *templates.Parser
	ownsParser       bool // true when the engine created the parser and may purge it on Close
	// protocolInitialized is true when this engine created the protocol state of
	// its execution id. An engine that found the state already there, because
	// another engine holds the same id, uses it without owning it.
	protocolInitialized bool
	authprovider        authprovider.AuthProvider

	metadataIndex     *metadataindex.Index
	metadataIndexOnce sync.Once

	// unexported meta options
	opts           *types.Options
	interactshOpts *interactsh.Options
	hostErrCache   *hosterrorscache.Cache
	customWriter   output.Writer
	pdcpWriter     *pdcp.UploadWriter
	pdcpSetupErr   error
	customProgress progress.Progress
	rc             reporting.Client
	reportingOpts  *reporting.Options
	executerOpts   *protocols.ExecutorOptions

	// Logger instance for the engine
	Logger *gologger.Logger

	// Temporary directory for SDK-managed template files
	tmpDir string
}

func (e *NucleiEngine) getMetadataIndex() *metadataindex.Index {
	e.metadataIndexOnce.Do(func() {
		metadataIndex, err := metadataindex.NewDefaultIndex()
		if err != nil {
			e.Logger.Warning().Msgf("Could not create metadata cache: %v", err)

			return
		}

		e.metadataIndex = metadataIndex
		if err := e.metadataIndex.Load(); err != nil {
			e.Logger.Warning().Msgf("Could not load metadata cache: %v", err)
		}
	})

	return e.metadataIndex
}

// LoadAllTemplates loads all nuclei template based on given options
func (e *NucleiEngine) LoadAllTemplates() error {
	workflowLoader, err := workflow.NewLoader(e.executerOpts)
	if err != nil {
		return errkit.Wrapf(err, "Could not create workflow loader: %s", err)
	}
	e.executerOpts.WorkflowLoader = workflowLoader

	loaderConfig := loader.NewConfig(e.opts, e.catalog, e.executerOpts)
	if e.mode == threadSafe {
		loaderConfig.MetadataIndex = e.getMetadataIndex()
	}
	e.store, err = loader.New(loaderConfig)
	if err != nil {
		return errkit.Wrapf(err, "Could not create loader client: %s", err)
	}
	if err := e.store.Load(); err != nil {
		return errkit.Wrapf(err, "Could not load templates: %s", err)
	}
	e.templatesLoaded = true
	return nil
}

// GetTemplates returns all nuclei templates that are loaded
func (e *NucleiEngine) GetTemplates() []*templates.Template {
	if !e.templatesLoaded {
		_ = e.LoadAllTemplates()
	}
	if e.store == nil {
		return nil
	}
	return e.store.Templates()
}

// GetWorkflows returns all nuclei workflows that are loaded
func (e *NucleiEngine) GetWorkflows() []*templates.Template {
	if !e.templatesLoaded {
		_ = e.LoadAllTemplates()
	}
	if e.store == nil {
		return nil
	}
	return e.store.Workflows()
}

// LoadTargets(urls/domains/ips only) adds targets to the nuclei engine
func (e *NucleiEngine) LoadTargets(targets []string, probeNonHttp bool) {
	for _, target := range targets {
		if probeNonHttp {
			_ = e.inputProvider.SetWithProbe(e.opts.ExecutionId, target, e.httpxClient)
		} else {
			e.inputProvider.Set(e.opts.ExecutionId, target)
		}
	}
}

// maxTargetLineSize is the longest target line LoadTargetsFromReader reads.
// bufio.Scanner stops at 64 KiB by default, which a long URL can exceed.
const maxTargetLineSize = 16 * 1024 * 1024

// LoadTargetsFromReader adds targets(urls/domains/ips only) from reader to the nuclei engine
func (e *NucleiEngine) LoadTargetsFromReader(reader io.Reader, probeNonHttp bool) {
	buff := bufio.NewScanner(reader)
	buff.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxTargetLineSize)
	firstLine := true
	for buff.Scan() {
		line := buff.Text()
		// A UTF-8 byte order mark (written by Windows editors) only appears
		// at the start of the stream. Strip it from the first line alone: a
		// U+FEFF on a later line is data and must be preserved.
		if firstLine {
			line = strings.TrimPrefix(line, "\ufeff")
			firstLine = false
		}
		if probeNonHttp {
			_ = e.inputProvider.SetWithProbe(e.opts.ExecutionId, line, e.httpxClient)
		} else {
			e.inputProvider.Set(e.opts.ExecutionId, line)
		}
	}
	// the signature has no error to return, so at least say that the rest
	// of the targets was not loaded
	if err := buff.Err(); err != nil && e.Logger != nil {
		e.Logger.Warning().Msgf("Could not read all targets: %s", err)
	}
}

// LoadTargetsWithHttpData loads targets that contain http data from file it currently supports
// multiple formats like burp xml,openapi,swagger,proxify json
// Note: this is mutually exclusive with LoadTargets and LoadTargetsFromReader
func (e *NucleiEngine) LoadTargetsWithHttpData(filePath string, filemode string) error {
	e.opts.TargetsFilePath = filePath
	e.opts.InputFileMode = filemode
	httpProvider, err := provider.NewInputProvider(provider.InputOptions{Options: e.opts})
	if err != nil {
		e.opts.TargetsFilePath = ""
		e.opts.InputFileMode = ""
		return err
	}
	e.inputProvider = httpProvider
	return nil
}

// GetExecuterOptions returns the nuclei executor options
func (e *NucleiEngine) GetExecuterOptions() *protocols.ExecutorOptions {
	return e.executerOpts
}

// ParseTemplate parses a template from given data
// template verification status can be accessed from template.Verified
func (e *NucleiEngine) ParseTemplate(data []byte) (*templates.Template, error) {
	return templates.ParseTemplateFromReader(bytes.NewReader(data), nil, e.executerOpts)
}

// SignTemplate signs the template using given signer
func (e *NucleiEngine) SignTemplate(tmplSigner *signer.TemplateSigner, data []byte) ([]byte, error) {
	tmpl, err := e.ParseTemplate(data)
	if err != nil {
		// A template whose requests all come from an include fails the parse
		// before the refusal below is reached, so ask the bytes first and report
		// why it cannot be signed instead of the parse error.
		if refuseErr := templates.RefuseIncludeForSigning(data); refuseErr != nil {
			return data, refuseErr
		}
		return data, err
	}
	if len(tmpl.Workflows) > 0 {
		return data, templates.ErrNotATemplate
	}
	// the same refusal the file signer applies: a template that carries an
	// include directive cannot be signed into something the loader accepts. It is
	// asked before the signed check, or an already signed template that carries a
	// directive is reported as signed here and then refused when it is loaded.
	if err := templates.RefuseIncludeForSigning(data); err != nil {
		return data, err
	}
	if tmpl.Verified {
		// already signed
		return data, nil
	}
	signatureData, err := tmplSigner.Sign(data, tmpl)
	if err != nil {
		return data, err
	}
	buff := bytes.NewBuffer(tmplSigner.ContentToSign(data))
	buff.WriteString("\n" + signatureData)
	return buff.Bytes(), err
}

func (e *NucleiEngine) closeInternal() {
	if e.interactshClient != nil {
		e.interactshClient.Close()
	}
	if e.rc != nil {
		e.rc.Close()
	}
	if e.customWriter != nil {
		e.customWriter.Close()
	}
	if e.customProgress != nil {
		e.customProgress.Stop()
	}
	if e.hostErrCache != nil {
		e.hostErrCache.Close()
	}
	if e.executerOpts != nil && e.executerOpts.RateLimiter != nil {
		e.executerOpts.RateLimiter.Stop()
	}
	if e.rateLimiter != nil {
		e.rateLimiter.Stop()
	}
	if e.inputProvider != nil {
		e.inputProvider.Close()
	}
	if e.browserInstance != nil {
		e.browserInstance.Close()
	}
	if e.httpxClient != nil {
		_ = e.httpxClient.Close()
	}
	if e.metadataIndex != nil {
		if err := e.metadataIndex.Save(); err != nil {
			e.Logger.Warning().Msgf("Could not save metadata cache: %v", err)
		}
	}
	if e.tmpDir != "" {
		_ = os.RemoveAll(e.tmpDir)
	}
	if e.opts != nil {
		generators.ClearOptionsPayloadMap(e.opts)
	}
	generators.ClearPayloadFileCache()
	// Purge engine-owned template caches. A caller-supplied parser remains
	// untouched, while its engine-local compiled cache is always released.
	if e.compiledParser != nil && e.compiledParser != e.parser {
		e.compiledParser.CompiledCache().Purge()
	}
	if e.ownsParser && e.parser != nil {
		e.parser.Purge()
	}
}

// Close all resources used by nuclei engine
func (e *NucleiEngine) Close() {
	e.closeInternal()
	// only the engine that created the state of this execution id may remove it:
	// a second engine on the same id found it already there, and closing it would
	// leave the first engine without dialers
	if e.protocolInitialized && e.opts != nil {
		protocolinit.Close(e.opts.ExecutionId)
		// ownership is given up with the state: a second Close must not remove an
		// entry another engine has created for the same id since
		e.protocolInitialized = false
	}
}

// UploadError reports whether the upload enabled by WithPDCPUpload failed. It
// returns a *PDCPUploadError when results were not uploaded, another error when
// the upload could not start (for example without credentials), and nil when
// every result was uploaded or upload is not enabled. Call it after Close,
// which uploads the last results.
func (e *NucleiEngine) UploadError() error {
	if e.pdcpWriter != nil {
		return e.pdcpWriter.UploadError()
	}
	return e.pdcpSetupErr
}

// ExecuteCallbackWithCtx executes templates on targets and calls callback on each result(only if results are found)
// enable matcher-status option if you expect this callback to be called for all results regardless if it matched or not
func (e *NucleiEngine) ExecuteCallbackWithCtx(ctx context.Context, callback ...func(event *output.ResultEvent)) error {
	if !e.templatesLoaded {
		if err := e.LoadAllTemplates(); err != nil {
			return err
		}
	}
	if e.store == nil || (len(e.store.Templates()) == 0 && len(e.store.Workflows()) == 0) {
		return ErrNoTemplatesAvailable
	}
	if e.inputProvider.Count() == 0 {
		return ErrNoTargetsAvailable
	}

	filtered := []func(event *output.ResultEvent){}
	for _, cb := range callback {
		if cb != nil {
			filtered = append(filtered, cb)
		}
	}
	// Keep the engine callbacks (WithResultCallback) apart from the per-call
	// ones. The next call replaces the per-call callbacks, so an earlier call's
	// callbacks are not replayed, but they are not dropped on return either.
	e.callCallbacksMu.Lock()
	e.callCallbacks = filtered
	e.callCallbacksMu.Unlock()

	templatesAndWorkflows := append(e.store.Templates(), e.store.Workflows()...)
	if len(templatesAndWorkflows) == 0 {
		return ErrNoTemplatesAvailable
	}

	// Reset service placement and adaptive limits in place for compiled templates.
	e.executerOpts.ResetScanState()
	e.resetResumeProgress()

	_ = e.engine.ExecuteScanWithOpts(ctx, templatesAndWorkflows, e.inputProvider, false)

	// The scan ends either because it finished or because ctx was cancelled,
	// and in a cancelled scan the two happen at almost the same instant: the
	// cancel arrives while the scan is unwinding. Deciding on ctx.Err() after
	// the scan returns makes the answer depend on the context's state, not on
	// which of the two landed first.

	if err := ctx.Err(); err != nil {
		// Only a cancelled scan saves its progress; a finished scan has nothing
		// to resume.
		if e.opts.Resume != "" {
			if saveErr := e.saveResumeCfg(); saveErr != nil {
				// Join the save error so the caller learns the file was not
				// written, while errors.Is still matches the context error.
				return errors.Join(err, saveErr)
			}
		}

		return err
	}
	return nil
}

// ExecuteWithCallback is same as ExecuteCallbackWithCtx but with default context
// Note this is deprecated and will be removed in future major release
func (e *NucleiEngine) ExecuteWithCallback(callback ...func(event *output.ResultEvent)) error {
	ctx := context.Background()
	if e.ctx != nil {
		ctx = e.ctx
	}
	return e.ExecuteCallbackWithCtx(ctx, callback...)
}

// Options return nuclei Type Options
func (e *NucleiEngine) Options() *types.Options {
	return e.opts
}

// Engine returns core Executer of nuclei
func (e *NucleiEngine) Engine() *core.Engine {
	return e.engine
}

// Store returns store of nuclei
func (e *NucleiEngine) Store() *loader.Store {
	return e.store
}

// NewNucleiEngineCtx creates a new nuclei engine instance with given context
func NewNucleiEngineCtx(ctx context.Context, options ...NucleiSDKOptions) (*NucleiEngine, error) {
	// default options
	defaultOptions := types.DefaultOptions()
	e := &NucleiEngine{
		opts:   defaultOptions,
		mode:   singleInstance,
		ctx:    ctx,
		Logger: defaultOptions.Logger,
	}
	for _, option := range options {
		if err := option(e); err != nil {
			return nil, err
		}
	}
	if err := e.init(ctx); err != nil {
		// init may already own interactsh, a browser, a temp dir, and
		// reporting. Close is safe on a partial engine: executerOpts is
		// checked, and protocolinit.Close is a no-op before Init.
		e.Close()
		return nil, err
	}
	return e, nil
}

// Deprecated: use NewNucleiEngineCtx instead
func NewNucleiEngine(options ...NucleiSDKOptions) (*NucleiEngine, error) {
	return NewNucleiEngineCtx(context.Background(), options...)
}

// GetParser returns the template parser with cache
func (e *NucleiEngine) GetParser() *templates.Parser {
	return e.parser
}

// GetClusterTemplateIDs returns the template IDs for a given cluster ID
// Returns nil if the cluster ID doesn't exist or engine hasn't executed yet
func (e *NucleiEngine) GetClusterTemplateIDs(clusterID string) []string {
	if e.executerOpts == nil || e.executerOpts.ClusterMappings == nil {
		return nil
	}
	templateIDs, ok := e.executerOpts.ClusterMappings.Get(clusterID)
	if !ok {
		return nil
	}
	return templateIDs
}

// GetAllClusterMappings returns all cluster mappings
// Returns nil if engine hasn't executed yet
func (e *NucleiEngine) GetAllClusterMappings() map[string][]string {
	if e.executerOpts == nil || e.executerOpts.ClusterMappings == nil {
		return nil
	}

	return e.executerOpts.ClusterMappings.GetAll()
}
