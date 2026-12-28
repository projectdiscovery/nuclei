package loader

import (
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/logrusorgru/aurora/v4"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	yamlutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/projectdiscovery/utils/errkit"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	syncutil "github.com/projectdiscovery/utils/sync"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/rs/xid"
)

const (
	httpPrefix  = "http://"
	httpsPrefix = "https://"
	AuthStoreId = "auth_store"
)

var (
	TrustedTemplateDomains = config.TrustedTemplateDomains
)

// Config contains the configuration options for the loader
type Config struct {
	StoreId                  string // used to set store id (optional)
	Templates                []string
	TemplateURLs             []string
	Workflows                []string
	WorkflowURLs             []string
	ExcludeTemplates         []string
	IncludeTemplates         []string
	RemoteTemplateDomainList []string
	AITemplatePrompt         string

	Tags              []string
	ExcludeTags       []string
	Protocols         templateTypes.ProtocolTypes
	ExcludeProtocols  templateTypes.ProtocolTypes
	Authors           []string
	Severities        severity.Severities
	ExcludeSeverities severity.Severities
	IncludeTags       []string
	IncludeIds        []string
	ExcludeIds        []string
	IncludeConditions []string

	Catalog         catalog.Catalog
	ExecutorOptions *protocols.ExecutorOptions
	Logger          *gologger.Logger

	// MetadataIndex is an optional shared index borrowed by the store. The
	// caller remains responsible for persisting it.
	MetadataIndex *index.Index

	// TargetFilter narrows loading to the templates per-target profiles
	// select for at least one target; nil loads every filtered template.
	TargetFilter index.FilterFunc
}

// Store is a storage for loaded nuclei templates
type Store struct {
	id             string // id of the store (optional)
	tagFilter      *templates.TagFilter
	config         *Config
	finalTemplates []string
	finalWorkflows []string

	templates []*templates.Template
	workflows []*templates.Template

	preprocessor templates.Preprocessor

	logger *gologger.Logger

	// parserCacheOnce is used to cache the parser cache result
	parserCacheOnce func() *templates.Cache

	// metadataIndex is the template metadata cache
	metadataIndex *index.Index

	// indexFilter is the cached filter for metadata matching
	indexFilter *index.Filter

	// saveTemplatesIndexOnce is used to ensure we only save the metadata index
	// once
	saveMetadataIndexOnce func()

	// NotFoundCallback is called for each not found template
	// This overrides error handling for not found templates
	NotFoundCallback func(template string) bool
}

// NewConfig returns a new loader config
func NewConfig(options *types.Options, catalog catalog.Catalog, executerOpts *protocols.ExecutorOptions) *Config {
	loaderConfig := Config{
		Templates:                options.Templates,
		Workflows:                options.Workflows,
		RemoteTemplateDomainList: options.RemoteTemplateDomainList,
		TemplateURLs:             options.TemplateURLs,
		WorkflowURLs:             options.WorkflowURLs,
		ExcludeTemplates:         options.ExcludedTemplates,
		Tags:                     options.Tags,
		ExcludeTags:              options.ExcludeTags,
		IncludeTemplates:         options.IncludeTemplates,
		Authors:                  options.Authors,
		Severities:               options.Severities,
		ExcludeSeverities:        options.ExcludeSeverities,
		IncludeTags:              options.IncludeTags,
		IncludeIds:               options.IncludeIds,
		ExcludeIds:               options.ExcludeIds,
		Protocols:                options.Protocols,
		ExcludeProtocols:         options.ExcludeProtocols,
		IncludeConditions:        options.IncludeConditions,
		Catalog:                  catalog,
		ExecutorOptions:          executerOpts,
		AITemplatePrompt:         options.AITemplatePrompt,
		Logger:                   options.Logger,
	}
	loaderConfig.RemoteTemplateDomainList = config.EffectiveRemoteTemplateDomains(options.RemoteTemplateDomainList)
	return &loaderConfig
}

// New creates a new template store based on provided configuration
func New(cfg *Config) (*Store, error) {
	// tagFilter only for IncludeConditions (advanced filtering).
	// All other filtering (tags, authors, severities, IDs, protocols, paths) is
	// handled by [index.Filter].
	tagFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{
		IncludeConditions: cfg.IncludeConditions,
	})
	if err != nil {
		return nil, err
	}

	effectiveDomains := config.EffectiveRemoteTemplateDomains(cfg.RemoteTemplateDomainList)
	validateRemoteURL := func(rawURL string) error {
		return config.ValidateRemoteTemplateURL(rawURL, effectiveDomains)
	}
	var snapshots *utils.RemoteTemplateSnapshots
	if cfg.ExecutorOptions != nil {
		if parser, ok := cfg.ExecutorOptions.Parser.(*templates.Parser); ok && parser != nil && !cfg.ExecutorOptions.DoNotCache {
			snapshots = parser.RemoteSnapshots(utils.RemoteTemplatePolicyKey(effectiveDomains))
		}
	}
	if cfg.Catalog != nil {
		cfg.Catalog = utils.WithRemoteURLValidatorSnapshots(cfg.Catalog, validateRemoteURL, snapshots)
	} else if cfg.ExecutorOptions != nil && cfg.ExecutorOptions.Catalog != nil {
		cfg.Catalog = utils.WithRemoteURLValidatorSnapshots(cfg.ExecutorOptions.Catalog, validateRemoteURL, snapshots)
	}

	store := &Store{
		id:             cfg.StoreId,
		config:         cfg,
		tagFilter:      tagFilter,
		finalTemplates: cfg.Templates,
		finalWorkflows: cfg.Workflows,
		logger:         cfg.Logger,
	}

	store.parserCacheOnce = sync.OnceValue(func() *templates.Cache {
		if cfg.ExecutorOptions == nil || cfg.ExecutorOptions.Parser == nil {
			return nil
		}

		if parser, ok := cfg.ExecutorOptions.Parser.(*templates.Parser); ok {
			return parser.Cache()
		}

		return nil
	})

	// Initialize metadata index and filter (load from disk & cache for reuse).
	ownsMetadataIndex := cfg.MetadataIndex == nil
	store.metadataIndex = cfg.MetadataIndex
	if store.metadataIndex == nil {
		store.metadataIndex = store.loadTemplatesIndex()
	}
	store.indexFilter = store.buildIndexFilter()
	if cfg.ExecutorOptions != nil {
		metadataIndex := store.metadataIndex
		cfg.ExecutorOptions.TemplateVerificationCallback = func(templatePath string) *protocols.TemplateVerification {
			return getTemplateVerification(metadataIndex, templatePath)
		}
	}
	store.saveMetadataIndexOnce = sync.OnceFunc(func() {
		if store.metadataIndex == nil || !ownsMetadataIndex {
			return
		}

		if err := store.metadataIndex.Save(); err != nil {
			store.logger.Warning().Msgf("Could not save metadata cache: %v", err)
		} else {
			store.logger.Verbose().Msgf("Saved %d templates to metadata cache", store.metadataIndex.Size())
		}
	})

	// Do a check to see if we have URLs in templates flag, if so
	// we need to process them separately and remove them from the initial list
	var templatesFinal []string
	for _, template := range cfg.Templates {
		// TODO: Add and replace this with urlutil.IsURL() helper
		if stringsutil.HasPrefixAny(template, httpPrefix, httpsPrefix) {
			cfg.TemplateURLs = append(cfg.TemplateURLs, template)
		} else {
			templatesFinal = append(templatesFinal, template)
		}
	}

	// fix editor paths
	remoteTemplates := []string{}
	for _, v := range cfg.TemplateURLs {
		if _, err := urlutil.Parse(v); err == nil {
			remoteTemplates = append(remoteTemplates, handleTemplatesEditorURLs(v))
		} else {
			templatesFinal = append(templatesFinal, v) // something went wrong, treat it as a file
		}
	}

	cfg.TemplateURLs = remoteTemplates
	store.finalTemplates = templatesFinal

	urlBasedTemplatesProvided := len(cfg.TemplateURLs) > 0 || len(cfg.WorkflowURLs) > 0
	if urlBasedTemplatesProvided {
		remoteTemplates, remoteWorkflows, err := getRemoteTemplatesAndWorkflows(cfg.TemplateURLs, cfg.WorkflowURLs, cfg.RemoteTemplateDomainList)
		if err != nil {
			return store, err
		}

		store.finalTemplates = append(store.finalTemplates, remoteTemplates...)
		store.finalWorkflows = append(store.finalWorkflows, remoteWorkflows...)
	}

	// Handle AI template generation if prompt is provided
	if len(cfg.AITemplatePrompt) > 0 {
		aiTemplates, err := getAIGeneratedTemplates(cfg.AITemplatePrompt, cfg.ExecutorOptions.Options)
		if err != nil {
			return nil, err
		}
		store.finalTemplates = append(store.finalTemplates, aiTemplates...)
	}

	// Handle a dot as the current working directory
	if len(store.finalTemplates) == 1 && store.finalTemplates[0] == "." {
		currentDirectory, err := os.Getwd()
		if err != nil {
			return nil, errors.Wrap(err, "could not get current directory")
		}
		store.finalTemplates = []string{currentDirectory}
	}

	// Handle a case with no templates or workflows, where we use base directory
	if len(store.finalTemplates) == 0 && len(store.finalWorkflows) == 0 && !urlBasedTemplatesProvided {
		store.finalTemplates = []string{config.DefaultConfig.TemplatesDirectory}
	}

	return store, nil
}

func getTemplateVerification(metadataIndex *index.Index, templatePath string) *protocols.TemplateVerification {
	if metadataIndex == nil {
		return nil
	}

	metadata, found := metadataIndex.Get(templatePath)
	if !found {
		return nil
	}

	return &protocols.TemplateVerification{
		Verified:            metadata.Verified,
		Verifier:            metadata.TemplateVerifier,
		VerifierFingerprint: metadata.VerifierFingerprint,
		ContentDigest:       metadata.ContentDigest,
	}
}

func handleTemplatesEditorURLs(input string) string {
	parsed, err := url.Parse(input)
	if err != nil {
		return input
	}

	if !strings.HasSuffix(parsed.Hostname(), "cloud.projectdiscovery.io") {
		return input
	}

	// the URL already names a template file, whatever the case of its
	// extension, so it is not given a second one
	if config.GetTemplateFormatFromExt(parsed.Path) != config.Unknown {
		return input
	}

	parsed.Path = fmt.Sprintf("%s.yaml", parsed.Path)
	finalURL := parsed.String()

	return finalURL
}

// ReadTemplateFromURI should only be used for viewing templates
// and should not be used anywhere else like loading and executing templates
// there is no sandbox restriction here
func (store *Store) ReadTemplateFromURI(uri string, remote bool) ([]byte, error) {
	if stringsutil.HasPrefixAny(uri, httpPrefix, httpsPrefix) && remote {
		uri = handleTemplatesEditorURLs(uri)

		remoteTemplates, _, err := getRemoteTemplatesAndWorkflows([]string{uri}, nil, store.config.RemoteTemplateDomainList)
		if err != nil || len(remoteTemplates) == 0 {
			return nil, errkit.Wrapf(err, "Could not load template %s: got %v", uri, remoteTemplates)
		}

		effectiveDomains := config.EffectiveRemoteTemplateDomains(store.config.RemoteTemplateDomainList)
		client := utils.NewRemoteRetryableHTTPClient(func(target string) error {
			return config.ValidateRemoteTemplateURL(target, effectiveDomains)
		})
		if client == nil {
			return nil, errors.New("could not create remote HTTP client")
		}
		resp, err := client.Get(remoteTemplates[0])
		if err != nil {
			return nil, err
		}

		defer func() {
			_ = resp.Body.Close()
		}()

		return io.ReadAll(resp.Body)
	} else {
		return os.ReadFile(uri)
	}
}

func (store *Store) ID() string {
	return store.id
}

// Templates returns all the templates in the store
func (store *Store) Templates() []*templates.Template {
	return store.templates
}

// Workflows returns all the workflows in the store
func (store *Store) Workflows() []*templates.Template {
	return store.workflows
}

// RegisterPreprocessor allows a custom preprocessor to be passed to the store to run against templates
func (store *Store) RegisterPreprocessor(preprocessor templates.Preprocessor) {
	store.preprocessor = preprocessor
}

// Load loads all the templates from a store, performs filtering and returns
// the complete compiled templates for a nuclei execution configuration.
func (store *Store) Load() error {
	templates, err := store.LoadTemplates(store.finalTemplates)
	if err != nil {
		return err
	}
	store.templates = templates
	store.workflows = store.LoadWorkflows(store.finalWorkflows)
	return nil
}

var templateIDPathMap map[string]string

func init() {
	templateIDPathMap = make(map[string]string)
}

// buildIndexFilter creates an [index.Filter] from the store configuration.
// This filter handles all basic filtering (paths, tags, authors, severities,
// IDs, protocols). Advanced IncludeConditions filtering is handled separately
// by tagFilter.
func (store *Store) buildIndexFilter() *index.Filter {
	includeTemplates, _ := store.config.Catalog.GetTemplatesPath(store.config.IncludeTemplates)
	excludeTemplates, _ := store.config.Catalog.GetTemplatesPath(store.config.ExcludeTemplates)

	return &index.Filter{
		Authors:              normalizeFilterValues(store.config.Authors),
		Tags:                 normalizeFilterValues(store.config.Tags),
		ExcludeTags:          normalizeFilterValues(store.config.ExcludeTags),
		IncludeTags:          normalizeFilterValues(store.config.IncludeTags),
		IDs:                  normalizeFilterValues(store.config.IncludeIds),
		ExcludeIDs:           normalizeFilterValues(store.config.ExcludeIds),
		IncludeTemplates:     includeTemplates,
		ExcludeTemplates:     excludeTemplates,
		Severities:           []severity.Severity(store.config.Severities),
		ExcludeSeverities:    []severity.Severity(store.config.ExcludeSeverities),
		ProtocolTypes:        []templateTypes.ProtocolType(store.config.Protocols),
		ExcludeProtocolTypes: []templateTypes.ProtocolType(store.config.ExcludeProtocols),
	}
}

// normalizeFilterValues trims whitespace and lowercases each value, matching
// the normalization applied to template metadata at parse time
// (stringslice.StringSlice.Normalize). Without it, padded or mixed-case
// filter values (e.g. from the SDK) never match the normalized template
// tags, authors or IDs the index holds.
//
// Entries are not split on commas: CSV expansion happens at the input
// boundary (goflags tokenizes and lowercases the CLI flags), so any comma
// inside a slice entry is a literal character, like the comma in a quoted
// author name.
func normalizeFilterValues(values []string) []string {
	if len(values) == 0 {
		return values
	}
	normalized := make([]string, len(values))
	for i, value := range values {
		normalized[i] = strings.ToLower(strings.TrimSpace(value))
	}
	return normalized
}

// selectedByTargets reports whether some target's profile selects the template.
func (store *Store) selectedByTargets(metadata *index.Metadata) bool {
	return store.config.TargetFilter == nil || store.config.TargetFilter(metadata)
}

func (store *Store) loadTemplatesIndex() *index.Index {
	var metadataIdx *index.Index

	idx, err := index.NewDefaultIndex()
	if err != nil {
		store.logger.Warning().Msgf("Could not create metadata cache: %v", err)
	} else {
		metadataIdx = idx
		if err := metadataIdx.Load(); err != nil {
			store.logger.Warning().Msgf("Could not load metadata cache: %v", err)
		}
	}

	return metadataIdx
}

func (store *Store) cacheValidatedMetadata(templatePath string, template *templates.Template, source []byte, stamp fileStamp) *index.Metadata {
	metadata := index.NewMetadataFromTemplate(templatePath, template)
	// An entry may only answer for a parse that reads the same text. Include
	// expansion merges the included files into the parse, and neither this entry
	// nor the stat below describes them, so a template that expands an include is
	// left unvalidated: only the parse can tell whether an included file changed.
	// The source the parser caches is the preprocessed text, so the file itself
	// is what says whether an include was merged into the parse. A reread that
	// fails leaves that question open, and an open question is not a validation:
	// only the parse can answer it.
	if yamlutil.HasIncludes(source) {
		metadata.Validation = index.ValidationUnknown
	} else if hasIncludes, known := templateFileHasIncludes(templatePath); !known || hasIncludes {
		metadata.Validation = index.ValidationUnknown
	} else if parser, ok := store.config.ExecutorOptions.Parser.(*templates.Parser); ok {
		metadata.Validation = index.ValidationStrict
		if parser.NoStrictSyntax {
			metadata.Validation = index.ValidationLax
		}
	}

	if !stamp.ok {
		return metadata
	}
	metadata.ModTime = stamp.modTime
	metadata.Size = stamp.size

	// The index is keyed on the file's modification time and size, and the
	// metadata of a template with includes describes content the file does not
	// hold: once an included file changes, the entry still looks valid and a tag
	// filter skips the template before it is parsed again. Such a template is
	// returned without being stored.
	if template.ExpandedIncludes {
		return metadata
	}

	store.metadataIndex.Set(templatePath, metadata)
	return metadata
}

// templateFileHasIncludes reports whether the template file carries an include
// directive, which the parse merges into the template, and whether that could be
// read at all.
func templateFileHasIncludes(templatePath string) (hasIncludes bool, known bool) {
	data, err := os.ReadFile(templatePath)
	if err != nil {
		return false, false
	}

	return yamlutil.HasIncludes(data), true
}

// metadataValidForParser reports whether the index entry describes the file the
// parser would read now, and so may decide anything about it: an entry validated
// under a different syntax policy does not, and neither does an entry for a parse
// that expanded an include, which cacheValidatedMetadata records as unvalidated.
func (store *Store) metadataValidForParser(metadata *index.Metadata) bool {
	parser, ok := store.config.ExecutorOptions.Parser.(*templates.Parser)

	return ok && metadata.IsValidatedFor(!parser.NoStrictSyntax)
}

// fileStamp is the stat an entry records. It is taken before the template is
// read, so a file replaced while it is being parsed leaves an entry whose stamp
// is older than the file: the next lookup sees the mismatch and reads the file
// again, instead of pairing the parse of the old bytes with the new stamp.
type fileStamp struct {
	modTime time.Time
	size    int64
	ok      bool
}

// stampTemplateFile reads the stat an entry records, and reports whether it
// could: a file that cannot be stat-ed gives an entry that is not written.
func stampTemplateFile(templatePath string) fileStamp {
	info, err := os.Stat(templatePath)
	if err != nil {
		return fileStamp{}
	}

	return fileStamp{modTime: info.ModTime(), size: info.Size(), ok: true}
}

// templateSource returns the source the parser cached for a template, when it is
// still there.
func (store *Store) templateSource(templatePath string) []byte {
	cache := store.parserCacheOnce()
	if cache == nil {
		return nil
	}
	_, source, _ := cache.Has(templatePath)

	return source
}

// LoadTemplateTags loads template tags count using metadata index when possible.
//
// This method is optimized for tag listing (`-tgl`) and avoids loading all
// templates into the store.
func (store *Store) LoadTemplateTags() (map[string]int, error) {
	defer store.saveMetadataIndexOnce()

	templatePaths, errs := store.config.Catalog.GetTemplatesPath(store.finalTemplates)
	store.logErroredTemplates(errs)

	tagsMap := make(map[string]int)
	indexFilter := store.indexFilter

	templatesCache := store.parserCacheOnce()
	if templatesCache == nil {
		return nil, errors.New("invalid parser")
	}

	// Include conditions require a parsed template and cannot be evaluated from
	// metadata alone.
	requiresTemplateParse := len(store.config.IncludeConditions) > 0

	for _, templatePath := range templatePaths {
		if store.metadataIndex != nil {
			if metadata, found := store.metadataIndex.Get(templatePath); found {
				// An entry that does not describe the file must not decide the
				// filter either: the parse below answers both questions.
				if !store.metadataValidForParser(metadata) {
					metadata = nil
				}

				if metadata != nil && !indexFilter.Matches(metadata) {
					continue
				}

				// metadata is nil unless it passed metadataValidForParser above, so
				// the entry that reaches here already describes the file.
				if metadata != nil && !requiresTemplateParse {
					for _, tag := range metadata.Tags {
						tagsMap[tag]++
					}
					continue
				}
			}
		}

		stamp := stampTemplateFile(templatePath)
		loaded, err := store.config.ExecutorOptions.Parser.LoadTemplate(templatePath, store.tagFilter, nil, store.config.Catalog)
		if err != nil {
			if strings.Contains(err.Error(), templates.ErrExcluded.Error()) {
				stats.Increment(templates.ExcludedWeakMatcherTemplateStats)
				if config.DefaultConfig.LogAllEvents {
					store.logger.Print().Msgf("[%v] %v\n", aurora.Yellow("WRN").String(), err.Error())
				}
				continue
			}

			store.logger.Warning().Msg(err.Error())
			continue
		}

		if !loaded {
			continue
		}

		template := store.cachedOrRemoteTemplate(templatePath, templatesCache)
		if template == nil {
			continue
		}

		var metadata *index.Metadata
		if store.metadataIndex != nil {
			metadata = store.cacheValidatedMetadata(templatePath, template, store.templateSource(templatePath), stamp)
		} else {
			metadata = index.NewMetadataFromTemplate(templatePath, template)
		}

		if metadata != nil && !indexFilter.Matches(metadata) {
			continue
		}

		for _, tag := range template.Info.Tags.ToSlice() {
			tagsMap[tag]++
		}
	}

	return tagsMap, nil
}

// listingTemplate builds the template a -tl or -td listing shows from the index
// entry of that path. The entry was written by a full parse of the file as it
// is now (same modification time and size, same parser strictness), so its id,
// name, authors, tags and severity are the parsed ones. A listing needs those
// and the path, which is why it does not read and parse every template to
// print them.
func listingTemplate(metadata *index.Metadata) *templates.Template {
	if metadata == nil || metadata.ID == "" {
		return nil
	}

	info := model.Info{
		Name:    metadata.Name,
		Authors: stringslice.StringSlice{Value: metadata.Authors},
		Tags:    stringslice.StringSlice{Value: metadata.Tags},
	}
	for _, supported := range severity.GetSupportedSeverities() {
		if supported.String() == metadata.Severity {
			info.SeverityHolder.Severity = supported
			break
		}
	}

	return &templates.Template{ID: metadata.ID, Path: metadata.FilePath, Info: info}
}

// LoadTemplatesOnlyMetadata loads only the metadata of the templates
// comparePaths orders two paths by their slash form: the separator sorts
// differently on Windows, so comparing the native form would keep a different
// file when two share a template ID.
func comparePaths(a, b string) int {
	return strings.Compare(filepath.ToSlash(a), filepath.ToSlash(b))
}

func (store *Store) LoadTemplatesOnlyMetadata() error {
	defer store.saveMetadataIndexOnce()

	templatePaths, errs := store.config.Catalog.GetTemplatesPath(store.finalTemplates)
	store.logErroredTemplates(errs)

	indexFilter := store.indexFilter
	validPaths := make(map[string]struct{})
	// listing holds the templates answered from the index, which skip the read
	// and the parse below
	listing := make(map[string]*templates.Template)

	isListOrDisplay := store.config.ExecutorOptions.Options.TemplateList ||
		store.config.ExecutorOptions.Options.TemplateDisplay
	// A -jsonl listing serializes the whole info block (internal/runner), and the
	// index only holds the fields a plain listing prints, so that listing parses.
	// -td -jsonl prints the template body rather than json, so it stays on the
	// index path.
	jsonlListing := store.config.ExecutorOptions.Options.JSONL &&
		!store.config.ExecutorOptions.Options.TemplateDisplay
	// Include conditions need the parsed template, so nothing can be answered
	// from the index for them.
	requiresTemplateParse := len(store.config.IncludeConditions) > 0

	for _, templatePath := range templatePaths {
		var cachedMetadata *index.Metadata

		if store.metadataIndex != nil {
			if metadata, found := store.metadataIndex.Get(templatePath); found {
				// An entry that does not describe the file must not decide the
				// filter: the parse below answers both questions from what the file
				// holds now.
				if !store.metadataValidForParser(metadata) {
					metadata = nil
				}

				if metadata != nil && !indexFilter.Matches(metadata) {
					continue
				}

				cachedMetadata = metadata
			}
		}

		// A listing is answered from the index only when the index describes what
		// the listing prints: a -jsonl listing serializes the whole info block,
		// which the index does not hold, and a template parsed with include
		// expansion takes part of its info from a file the index does not
		// describe.
		if isListOrDisplay && !jsonlListing && !requiresTemplateParse &&
			cachedMetadata != nil {
			if template := listingTemplate(cachedMetadata); template != nil {
				listing[templatePath] = template
				validPaths[templatePath] = struct{}{}
				continue
			}
		}

		// Metadata-only loading still applies the configured tag filter.
		stamp := stampTemplateFile(templatePath)
		loaded, err := store.config.ExecutorOptions.Parser.LoadTemplate(templatePath, store.tagFilter, nil, store.config.Catalog)
		if err != nil {
			if strings.Contains(err.Error(), templates.ErrExcluded.Error()) {
				stats.Increment(templates.ExcludedWeakMatcherTemplateStats)

				if config.DefaultConfig.LogAllEvents {
					store.logger.Print().Msgf("[%v] %v\n", aurora.Yellow("WRN").String(), err.Error())
				}

				continue
			}

			store.logger.Warning().Msg(err.Error())
		}

		if !loaded {
			continue
		}

		// An entry that survived metadataValidForParser above already describes the
		// file as it is now, and the filter was applied to it, so only a template
		// with no entry is recorded again here.
		if template := store.cachedOrRemoteTemplate(templatePath, store.parserCacheOnce()); template != nil {
			if cachedMetadata == nil {
				var metadata *index.Metadata

				if store.metadataIndex != nil {
					metadata = store.cacheValidatedMetadata(templatePath, template, store.templateSource(templatePath), stamp)
				} else {
					metadata = index.NewMetadataFromTemplate(templatePath, template)
				}

				if !indexFilter.Matches(metadata) {
					continue
				}
			} else if !indexFilter.Matches(index.NewMetadataFromTemplate(templatePath, template)) {
				// The parse above read the file again, and an edit between the
				// index lookup and that read would leave the filter above judging
				// the entry's tags rather than the file's. The parse is what the
				// listing prints, so the filter is applied to it too. Nothing is
				// recorded for it: an entry for a file the index did not describe
				// is written by the next run that parses it from a clean lookup.
				continue
			}
		}

		validPaths[templatePath] = struct{}{}
	}

	templatesCache := store.parserCacheOnce()
	if templatesCache == nil {
		return errors.New("invalid parser")
	}

	loadedTemplateIDs := mapsutil.NewSyncLockMap[string, struct{}]()
	caps := templates.CapabilitiesFromOptions(store.config.ExecutorOptions.Options)

	// Path order decides which file is kept when two share a template ID, so
	// the kept file doesn't depend on map iteration order.
	for _, templatePath := range slices.SortedFunc(maps.Keys(validPaths), comparePaths) {
		template, ok := listing[templatePath]
		if !ok {
			template = store.cachedOrRemoteTemplate(templatePath, templatesCache)
		}
		if template == nil {
			continue
		}

		if !isListOrDisplay {
			if missingCaps := template.MissingLoadCapabilities(caps); len(missingCaps) > 0 {
				store.noteMissingCapabilities(templatePath, missingCaps)
				continue
			}
		}

		if loadedTemplateIDs.Has(template.ID) {
			store.logger.Debug().Msgf("Skipping duplicate template ID '%s' from path '%s'", template.ID, templatePath)
			continue
		}

		_ = loadedTemplateIDs.Set(template.ID, struct{}{})
		template.Path = templatePath
		store.templates = append(store.templates, template)
	}

	return nil
}

func (store *Store) noteMissingCapabilities(templatePath string, missingCaps []templates.Capability) {
	for _, capability := range missingCaps {
		stats.Increment(capability.Stat())
		if config.DefaultConfig.LogAllEvents {
			store.logger.Warning().Msg(capability.MissingFlagMessage(templatePath))
		}
	}
}

// ValidateTemplates takes a list of templates and validates them
// erroring out on discovering any faulty templates.
func (store *Store) ValidateTemplates() error {
	templatePaths, errs := store.config.Catalog.GetTemplatesPath(store.finalTemplates)
	notFound := store.logErroredTemplates(errs)

	workflowPaths, errs := store.config.Catalog.GetTemplatesPath(store.finalWorkflows)
	notFound += store.logErroredTemplates(errs)

	templatePathsMap := make(map[string]struct{}, len(templatePaths))
	for _, path := range templatePaths {
		templatePathsMap[path] = struct{}{}
	}

	workflowPathsMap := make(map[string]struct{}, len(workflowPaths))
	for _, path := range workflowPaths {
		workflowPathsMap[path] = struct{}{}
	}

	// a path that can't be resolved is not validated, so it can't count as valid
	if store.areTemplatesValid(templatePathsMap) && store.areWorkflowsValid(workflowPathsMap) && notFound == 0 {
		return nil
	}

	return errors.New("errors occurred during template validation")
}

func (store *Store) areWorkflowsValid(filteredWorkflowPaths map[string]struct{}) bool {
	return store.areWorkflowOrTemplatesValid(filteredWorkflowPaths, func(templatePath string, tagFilter *templates.TagFilter) (bool, error) {
		return store.config.ExecutorOptions.Parser.LoadWorkflow(templatePath, store.config.Catalog)
	})
}

func (store *Store) areTemplatesValid(filteredTemplatePaths map[string]struct{}) bool {
	return store.areWorkflowOrTemplatesValid(filteredTemplatePaths, func(templatePath string, tagFilter *templates.TagFilter) (bool, error) {
		return store.config.ExecutorOptions.Parser.LoadTemplate(templatePath, store.tagFilter, nil, store.config.Catalog)
	})
}

func (store *Store) areWorkflowOrTemplatesValid(filteredTemplatePaths map[string]struct{}, load func(templatePath string, tagFilter *templates.TagFilter) (bool, error)) bool {
	areTemplatesValid := true

	for templatePath := range filteredTemplatePaths {
		if _, err := load(templatePath, store.tagFilter); err != nil {
			if isParsingError(store, "Error occurred loading template %s: %s\n", templatePath, err) {
				areTemplatesValid = false
				continue
			}
		}

		// The load step validates the parsed definition and filters templates.
		// FYI parse must still run because protocol compilation can surface
		// additional validation errors.
		template, err := templates.Parse(templatePath, store.preprocessor, store.parseExecutorOptions())
		if err != nil {
			if isParsingError(store, "Error occurred parsing template %s: %s\n", templatePath, err) {
				areTemplatesValid = false
				continue
			}
		}

		if template == nil {
			// NOTE(dwisiswant0): possibly global matchers template.
			// This could definitely be handled better, for example by returning an
			// `ErrGlobalMatchersTemplate` during `templates.Parse` and checking it
			// with `errors.Is`.
			//
			// However, I'm not sure if every reference to it should be handled
			// that way. Returning a `templates.Template` pointer would mean it's
			// an active template (sending requests), and adding a specific field
			// like `isGlobalMatchers` in `templates.Template` (then checking it
			// with a `*templates.Template.IsGlobalMatchersEnabled` method) would
			// just introduce more unknown issues - like during template
			// clustering, AFAIK.
			continue
		} else {
			if existingTemplatePath, found := templateIDPathMap[template.ID]; !found {
				templateIDPathMap[template.ID] = templatePath
			} else {
				// TODO: until https://github.com/projectdiscovery/nuclei-templates/issues/11324 is deployed
				// disable strict validation to allow GH actions to run
				// areTemplatesValid = false
				store.logger.Warning().Msgf("Found duplicate template ID during validation '%s' => '%s': %s\n", templatePath, existingTemplatePath, template.ID)
			}
		}

		// A scan skips an unsigned template when -disable-unsigned-templates is
		// set, so validation must not call that template valid: a CI gate that
		// runs -validate would pass a template the scan then refuses to use.
		if !template.HasWorkflows() && !template.Verified && store.config.ExecutorOptions.Options.DisableUnsignedTemplates {
			store.logger.Warning().Msgf("Unsigned template %s (%s) would be skipped by the scan: -disable-unsigned-templates is set\n", templatePath, template.ID)
			areTemplatesValid = false
			continue
		}

		// A scan skips an unsigned code template, an unsigned javascript template
		// and a template that signs its own requests whatever
		// -disable-unsigned-templates says. Validation says so, because a template
		// no scan runs is worth knowing about, but it does not fail: -validate
		// answers whether a template is well formed, and signing is a separate step
		// that happens later. nuclei-templates signs on merge to main and validates
		// unsigned templates in its own PR check, so failing here would reject
		// every new template before it can be signed.
		if !template.HasWorkflows() {
			switch template.UnsignedSkipReason() {
			case templates.UnsignedSkipCode:
				store.logger.Warning().Msgf("Unsigned code template %s (%s) would be skipped by the scan: code templates run arbitrary commands, so only signed ones are loaded\n", templatePath, template.ID)
			case templates.UnsignedSkipJavascript:
				store.logger.Warning().Msgf("Unsigned javascript template %s (%s) would be skipped by the scan: javascript templates expose Go-backed modules, so only signed ones are loaded\n", templatePath, template.ID)
			case templates.UnsignedSkipRequestSignature:
				store.logger.Warning().Msgf("Unsigned template %s (%s) would be skipped by the scan: it signs its requests, so only a signed template is loaded\n", templatePath, template.ID)
			}
		}

		// A workflow is validated through the templates it names, whichever
		// flag handed it over: a workflow step runs the same way whether the
		// file came from -w or from a directory given to -t.
		if !areWorkflowTemplatesValid(store, templatePath, template.Workflows, false) {
			areTemplatesValid = false
			continue
		}
	}

	return areTemplatesValid
}

func areWorkflowTemplatesValid(store *Store, workflowPath string, workflows []*workflows.WorkflowTemplate, nested bool) bool {
	for _, workflow := range workflows {
		// A workflow file can carry an empty entry, which the scan cannot run.
		// Validation reports it rather than dereferencing it.
		if workflow == nil {
			store.logger.Error().Msgf("Workflow step is empty\n")
			return false
		}

		// A step that selects its templates by tag names no path. The tags are
		// resolved against the templates directory when the workflow loads.
		// A step with neither is one the scan rejects, so it fails validation
		// here as well, before anything below reads the step.
		if workflow.Template == "" && workflow.Tags.IsEmpty() {
			store.logger.Error().Msgf("Workflow step has neither a template nor tags\n")
			return false
		}

		if !areWorkflowTemplatesValid(store, workflowPath, workflow.Subtemplates, true) {
			return false
		}

		// A matcher's subtemplates run once the step matched, so they are part
		// of the workflow and are resolved like the step's own subtemplates.
		for _, matcher := range workflow.Matchers {
			if matcher == nil {
				store.logger.Error().Msgf("Workflow matcher is empty\n")
				return false
			}
			if !areWorkflowTemplatesValid(store, workflowPath, matcher.Subtemplates, true) {
				return false
			}
		}

		// A step that names its templates by tag runs those templates, and the
		// path it also carries is not used, so there is nothing to resolve.
		// Resolve the tags as the workflow loader does, so a tag that selects
		// no template fails validation instead of running nothing.
		if !workflow.Tags.IsEmpty() {
			tagLoader := store.config.ExecutorOptions.WorkflowLoader
			// A step whose children run is selected by exclusion only, the way
			// compilation treats it: the child runs whatever the parent's tags
			// select, so the parent's tags must not drop it. Compilation grants
			// that only when a child actually has executers, so validation
			// resolves the children through the same filters rather than reading
			// their names: a child the filters drop leaves the step with nothing
			// to run, and its own tags then have to match.
			noValidate := tagLoader != nil && workflowHasLoadableSubtemplates(tagLoader, store.config.Catalog, workflowPath, workflow, store.config.RemoteTemplateDomainList)
			if tagLoader != nil && len(tagLoader.GetTemplatePathsByTags(workflow.Tags.ToSlice(), noValidate)) == 0 {
				// Compilation skips a nested step whose tags select nothing: the
				// workflow still runs the templates its own step loaded, and only
				// this step's children are lost, which compilation reports as a
				// warning. Validation says the same rather than failing a workflow
				// the scan would run. The workflow's own step is still an error,
				// because nothing in that file would run.
				if nested {
					store.logger.Warning().Msgf("Workflow step tags %s matched no templates\n", workflow.Tags.String())
					continue
				}
				store.logger.Error().Msgf("Workflow step tags %s matched no templates\n", workflow.Tags.String())
				return false
			}
			continue
		}
		if workflow.Template == "" {
			continue
		}

		// A step can name its template by URL, which the workflow loader fetches
		// when it loads the workflow; verify scheme and remote-template-domain allowlist.
		if strings.Contains(workflow.Template, urlutil.SchemeSeparator) {
			if err := config.ValidateRemoteTemplateStepURL(workflow.Template, store.config.RemoteTemplateDomainList); err != nil {
				store.logger.Error().Msgf("Error occurred loading template %s: %s\n", workflow.Template, err)
				return false
			}
			continue
		}

		// A step resolves against the workflow file when the catalog cannot
		// find it, as the scan does.
		_, err := store.config.Catalog.GetTemplatePath(templates.WorkflowStepPath(store.config.Catalog, workflowPath, workflow.Template))
		if err != nil {
			if isParsingError(store, "Error occurred loading template %s: %s\n", workflow.Template, err) {
				return false
			}
		}
	}

	return true
}

func isParsingError(store *Store, message string, template string, err error) bool {
	if errors.Is(err, templates.ErrExcluded) {
		return false
	}

	if errors.Is(err, templates.ErrCreateTemplateExecutor) {
		return false
	}

	store.logger.Error().Msgf(message, template, err)

	return true
}

// LoadTemplates takes a list of templates and returns paths for them
func (store *Store) LoadTemplates(templatesList []string) ([]*templates.Template, error) {
	return store.LoadTemplatesWithTags(templatesList, nil)
}

// cachedOrRemoteTemplate resolves templatePath through the store's execution-local
// snapshot when remote URL caching is bypassed, ensuring stale shared-cache
// entries cannot shadow the active store's accepted response.
func (store *Store) cachedOrRemoteTemplate(templatePath string, templatesCache *templates.Cache) *templates.Template {
	if utils.ShouldBypassTemplateCache(templatePath, store.config.Catalog) {
		if parsed, parseErr := store.config.ExecutorOptions.Parser.ParseTemplate(templatePath, store.config.Catalog); parseErr == nil {
			template, _ := parsed.(*templates.Template)
			return template
		}
		return nil
	}
	if templatesCache == nil {
		return nil
	}
	template, _, _ := templatesCache.Has(templatePath)
	return template
}

// parseExecutorOptions returns a copy of ExecutorOptions bound to the store's
// validating catalog wrapper without mutating or freezing the caller's pointer.
func (store *Store) parseExecutorOptions() *protocols.ExecutorOptions {
	if store.config.ExecutorOptions == nil {
		return nil
	}
	execOpts := store.config.ExecutorOptions.Copy()
	if store.config.Catalog != nil {
		execOpts.Catalog = store.config.Catalog
	}
	return execOpts
}

// LoadWorkflows takes a list of workflows and returns paths for them
func (store *Store) LoadWorkflows(workflowsList []string) []*templates.Template {
	includedWorkflows, errs := store.config.Catalog.GetTemplatesPath(workflowsList)
	store.logErroredTemplates(errs)

	loadedWorkflows := make([]*templates.Template, 0, len(includedWorkflows))
	for _, workflowPath := range includedWorkflows {
		loaded, err := store.config.ExecutorOptions.Parser.LoadWorkflow(workflowPath, store.config.Catalog)
		if err != nil {
			store.logger.Warning().Msgf("Could not load workflow %s: %s\n", workflowPath, err)
		}

		if loaded {
			parsed, err := templates.Parse(workflowPath, store.preprocessor, store.parseExecutorOptions())
			if err != nil {
				store.logger.Warning().Msgf("Could not parse workflow %s: %s\n", workflowPath, err)
			} else if parsed != nil {
				loadedWorkflows = append(loadedWorkflows, parsed)
			}
		}
	}

	return loadedWorkflows
}

// LoadTemplatesWithTags takes a list of templates and extra tags
// returning templates that match.
// Returns an error if dialers are not initialized for the given execution ID.
func (store *Store) LoadTemplatesWithTags(templatesList, tags []string) ([]*templates.Template, error) {
	defer store.saveMetadataIndexOnce()

	indexFilter := store.indexFilter
	requiresTemplateParse := len(store.config.IncludeConditions) > 0

	includedTemplates, errs := store.config.Catalog.GetTemplatesPath(templatesList)
	store.logErroredTemplates(errs)

	loadedTemplates := sliceutil.NewSyncSlice[*templates.Template]()

	loadTemplate := func(tmpl *templates.Template) {
		loadedTemplates.Append(tmpl)
	}

	// noteExcludedByTag surfaces a template the index filter dropped because it
	// carries a tag from the .nuclei-ignore defaults. Without it the exclusion is
	// silent at every verbosity level.
	//
	// indexFilter.ExcludeTags is a merge of CLI -exclude-tags and the ignore-file
	// tags, so it must be matched against the ignore-file tags specifically:
	// otherwise user-requested -exclude-tags drops would be mislabeled as
	// .nuclei-ignore exclusions.
	// The CLI runner and SDK engine already warn once when the active
	// .nuclei-ignore file is missing, so treat os.ErrNotExist quietly as no
	// ignore-file tags while still returning other read or parse errors.
	ignoreFile, err := config.ReadIgnoreFile()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The index filter lowercases and trims its tags, so the exclusion notice
	// has to compare the ignore-file tags the same way.
	ignoreFileTags := make([]string, 0, len(ignoreFile.Tags))
	for _, tag := range ignoreFile.Tags {
		if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" {
			ignoreFileTags = append(ignoreFileTags, tag)
		}
	}

	noteExcludedByTag := func(templatePath string, metadata *index.Metadata) {
		if len(ignoreFileTags) == 0 || !slices.ContainsFunc(ignoreFileTags, metadata.HasTag) {
			return
		}

		stats.Increment(templates.ExcludedWeakMatcherTemplateStats)
		if config.DefaultConfig.LogAllEvents {
			store.logger.Warning().Msgf("%v excluded from default run using .nuclei-ignore", templatePath)
		}
	}

	typesOpts := store.config.ExecutorOptions.Options
	caps := templates.CapabilitiesFromOptions(typesOpts)

	concurrency := typesOpts.TemplateLoadingConcurrency
	if concurrency <= 0 {
		concurrency = types.DefaultTemplateLoadingConcurrency
	}

	wgLoadTemplates, errWg := syncutil.New(syncutil.WithSize(concurrency))
	if errWg != nil {
		return nil, fmt.Errorf("could not create wait group: %w", errWg)
	}

	if typesOpts.ExecutionId == "" {
		typesOpts.ExecutionId = xid.New().String()
	}

	dialers := protocolstate.GetDialersWithId(typesOpts.ExecutionId)
	if dialers == nil {
		return nil, fmt.Errorf("dialers with executionId %s not found", typesOpts.ExecutionId)
	}

	for _, templatePath := range includedTemplates {
		wgLoadTemplates.Add()
		go func(templatePath string) {
			defer wgLoadTemplates.Done()

			var (
				metadata         *index.Metadata
				metadataReusable bool
			)

			if store.metadataIndex != nil {
				if cachedMetadata, found := store.metadataIndex.Get(templatePath); found {
					// An entry that does not describe the file must not decide a
					// filter here either: a template that expands an include takes
					// part of its info from a file the entry does not cover, so the
					// parse below answers from what the files hold now.
					if !store.metadataValidForParser(cachedMetadata) {
						cachedMetadata = nil
					}
					metadata = cachedMetadata
					if metadata != nil {
						if !indexFilter.Matches(metadata) {
							noteExcludedByTag(templatePath, metadata)
							return
						}

						if !store.selectedByTargets(metadata) {
							return
						}

						if len(tags) > 0 && !slices.ContainsFunc(tags, metadata.HasTag) {
							return
						}

						// metadata passed the same check above, so it describes
						// the file and one rule decides it.
						metadataReusable = true
					}
				}
			}

			var err error

			loaded := metadataReusable && !requiresTemplateParse
			if !loaded {
				loaded, err = store.config.ExecutorOptions.Parser.LoadTemplate(templatePath, store.tagFilter, tags, store.config.Catalog)
			}

			if loaded {
				stamp := stampTemplateFile(templatePath)
				parsed, err := templates.Parse(templatePath, store.preprocessor, store.parseExecutorOptions())

				verificationChanged := parsed != nil && (metadata == nil ||
					metadata.Verified != parsed.Verified ||
					metadata.TemplateVerifier != parsed.TemplateVerifier ||
					metadata.VerifierFingerprint != parsed.VerifierFingerprint() ||
					metadata.ContentDigest != parsed.ContentDigest())
				if parsed != nil && (!metadataReusable || verificationChanged) {
					if store.metadataIndex != nil {
						metadata = store.cacheValidatedMetadata(templatePath, parsed, store.templateSource(templatePath), stamp)
					} else {
						metadata = index.NewMetadataFromTemplate(templatePath, parsed)
					}

					if metadata != nil && !indexFilter.Matches(metadata) {
						noteExcludedByTag(templatePath, metadata)
						return
					}

					if metadata != nil && !store.selectedByTargets(metadata) {
						return
					}
				}

				if err != nil {
					// exclude templates not compatible with offline matching from total runtime warning stats
					if !errors.Is(err, templates.ErrIncompatibleWithOfflineMatching) {
						stats.Increment(templates.TemplateRuntimeWarningStats)
					}
					store.logger.Warning().Msgf("Could not parse template %s: %s\n", templatePath, err)
				} else if parsed != nil {
					if !parsed.Verified && typesOpts.DisableUnsignedTemplates {
						// skip unverified templates when prompted to
						stats.Increment(templates.SkippedUnverifiedTemplateStats)
						return
					}

					// A gate that skips an unsigned template is applied before the
					// missing-capability one, so an unsigned code template is counted
					// as such instead of as a template that only lacks -code.
					switch parsed.UnsignedSkipReason() {
					case templates.UnsignedSkipCode:
						stats.Increment(templates.SkippedUnverifiedCodeTemplateStats)
						if config.DefaultConfig.LogAllEvents {
							store.logger.Warning().Msgf("Unverified code template at %q", templatePath)
						}
						return
					case templates.UnsignedSkipJavascript:
						stats.Increment(templates.SkippedUnverifiedJavascriptTemplateStats)
						if config.DefaultConfig.LogAllEvents {
							store.logger.Warning().Msgf("Unverified javascript template at %q", templatePath)
						}
						return
					}

					if missingCaps := parsed.MissingLoadCapabilities(caps); len(missingCaps) > 0 {
						store.noteMissingCapabilities(templatePath, missingCaps)
						return
					}

					// if template has request signature like aws then only signed and verified templates are allowed
					if parsed.UnsignedSkipReason() == templates.UnsignedSkipRequestSignature {
						stats.Increment(templates.SkippedRequestSignatureTemplateStats)
						return
					}

					// DAST only templates
					// Skip DAST filter when loading auth templates
					if store.ID() != AuthStoreId && typesOpts.DAST {
						// check if the template is a DAST template
						// also allow global matchers template to be loaded
						if parsed.IsFuzzableRequest() || parsed.IsGlobalMatchersTemplate() {
							loadTemplate(parsed)
						}
					} else {
						loadTemplate(parsed)
					}
				}
			}
			if err != nil {
				if strings.Contains(err.Error(), templates.ErrExcluded.Error()) {
					stats.Increment(templates.ExcludedWeakMatcherTemplateStats)
					if config.DefaultConfig.LogAllEvents {
						store.logger.Warning().Msg(err.Error())
					}
					return
				}
				store.logger.Warning().Msg(err.Error())
			}
		}(templatePath)
	}

	wgLoadTemplates.Wait()

	sort.SliceStable(loadedTemplates.Slice, func(i, j int) bool {
		return comparePaths(loadedTemplates.Slice[i].Path, loadedTemplates.Slice[j].Path) < 0
	})

	// Templates are deduplicated by ID here rather than as they load: the load
	// runs on several goroutines, so deciding on arrival kept whichever file
	// finished first, and two runs could load different files with the same ID.
	// The first path in the sorted order above is the one kept.
	finalTemplates := make([]*templates.Template, 0, len(loadedTemplates.Slice))
	loadedTemplateIDs := make(map[string]struct{}, len(loadedTemplates.Slice))
	for _, tmpl := range loadedTemplates.Slice {
		if _, ok := loadedTemplateIDs[tmpl.ID]; ok {
			store.logger.Debug().Msgf("Skipping duplicate template ID '%s' from path '%s'", tmpl.ID, tmpl.Path)
			continue
		}
		loadedTemplateIDs[tmpl.ID] = struct{}{}
		finalTemplates = append(finalTemplates, tmpl)

		// increment signed/unsigned counters. RecordSignature creates the
		// counter for verifiers registered at runtime, which SignatureStats
		// does not preallocate.
		if tmpl.Verified {
			verifier := tmpl.TemplateVerifier
			if verifier == "" {
				verifier = keys.PDVerifier
			}
			templates.RecordSignature(verifier)
		} else {
			templates.RecordSignature(templates.Unsigned)
		}
	}

	return finalTemplates, nil
}

// IsHTTPBasedProtocolUsed returns true if http/headless protocol is being used for
// any templates.
func IsHTTPBasedProtocolUsed(store *Store) bool {
	templates := append(store.Templates(), store.Workflows()...)

	for _, template := range templates {
		if template.HasHTTPRequest() || template.HasHeadlessRequest() {
			return true
		}

		if template.HasWorkflows() {
			wfSteps := template.Workflows
			if template.CompiledWorkflow != nil {
				wfSteps = template.CompiledWorkflow.Workflows
			}
			if workflowContainsProtocol(wfSteps) {
				return true
			}
		}
	}
	return false
}

func workflowContainsProtocol(workflow []*workflows.WorkflowTemplate) bool {
	for _, workflow := range workflow {
		if workflow == nil {
			continue
		}
		for _, template := range workflow.Matchers {
			if template == nil {
				continue
			}
			if workflowContainsProtocol(template.Subtemplates) {
				return true
			}
		}
		if workflowContainsProtocol(workflow.Subtemplates) {
			return true
		}
		for _, executer := range workflow.Executers {
			if executer == nil {
				continue
			}
			if executer.TemplateType == templateTypes.HTTPProtocol || executer.TemplateType == templateTypes.HeadlessProtocol {
				return true
			}
		}
	}
	return false
}

// logErroredTemplates logs the templates that could not be found and returns
// how many of them were not handled by the NotFoundCallback.
func (s *Store) logErroredTemplates(erred map[string]error) int {
	notFound := 0
	for template, err := range erred {
		if s.NotFoundCallback == nil || !s.NotFoundCallback(template) {
			s.logger.Error().Msgf("Could not find template '%s': %s", template, err)
			notFound++
		}
	}
	return notFound
}

// workflowHasLoadableSubtemplates reports whether a step names a child the
// filters keep. Compilation lets a step through only when one of its children
// loaded, so a child the filters drop does not give the step the exclusion-only
// mode; the child is resolved here the way the workflow loader resolves it.
func workflowHasLoadableSubtemplates(loader model.WorkflowLoader, cat catalog.Catalog, workflowPath string, workflow *workflows.WorkflowTemplate, remoteDomains []string) bool {
	for _, child := range workflowChildren(workflow) {
		if workflowChildLoads(loader, cat, workflowPath, child, remoteDomains) {
			return true
		}
	}

	return false
}

// workflowChildren lists the steps a workflow step runs after it: its own
// subtemplates and the subtemplates of each of its matchers.
func workflowChildren(workflow *workflows.WorkflowTemplate) []*workflows.WorkflowTemplate {
	children := make([]*workflows.WorkflowTemplate, 0, len(workflow.Subtemplates))
	children = append(children, workflow.Subtemplates...)
	for _, matcher := range workflow.Matchers {
		if matcher != nil {
			children = append(children, matcher.Subtemplates...)
		}
	}
	return children
}

// workflowChildLoads reports whether a child step loads under the filters.
// Compilation gives a child the exclusion-only mode when one of its own
// children loaded, so the child's tags or path are resolved with the mode its
// own children give it: a leaf child stays under the full filters, which is
// what rejects a child the filters drop.
func workflowChildLoads(loader model.WorkflowLoader, cat catalog.Catalog, workflowPath string, child *workflows.WorkflowTemplate, remoteDomains []string) bool {
	if child == nil {
		return false
	}
	noValidate := workflowHasLoadableSubtemplates(loader, cat, workflowPath, child, remoteDomains)
	if !child.Tags.IsEmpty() {
		return len(loader.GetTemplatePathsByTags(child.Tags.ToSlice(), noValidate)) > 0
	}
	if child.Template == "" {
		return false
	}
	// A URL is fetched when the workflow loads only if it uses http(s) and an allowlisted host.
	if strings.Contains(child.Template, urlutil.SchemeSeparator) {
		return config.ValidateRemoteTemplateStepURL(child.Template, remoteDomains) == nil
	}
	return len(loader.GetTemplatePaths([]string{templates.WorkflowStepPath(cat, workflowPath, child.Template)}, noValidate)) > 0
}
