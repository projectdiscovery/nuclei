package workflow

import (
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader/filter"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	urlutil "github.com/projectdiscovery/utils/url"
)

type workflowLoader struct {
	pathFilter *filter.PathFilter
	tagFilter  *templates.TagFilter
	// the exclusions of tagFilter other than severities, see filters
	exclusions *templates.TagFilter
	options    *protocols.ExecutorOptions

	// every workflow step that selects templates by tag searches the whole
	// templates directory, so it is walked once per loader, and each template
	// is parsed once: going through the parser per step re-stats every cached
	// template, which is millions of stats when loading all workflows
	templatesDirectoryPaths func() []string
	parsedMu                sync.Mutex
	parsed                  map[string]*templates.Template
	allowedDomains          []string
	remoteCatalog           *utils.RemoteValidatingCatalog
}

// NewLoader returns a new workflow loader structure
func NewLoader(options *protocols.ExecutorOptions) (model.WorkflowLoader, error) {
	tagFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{
		Authors:           options.Options.Authors,
		Tags:              options.Options.Tags,
		ExcludeTags:       options.Options.ExcludeTags,
		IncludeTags:       options.Options.IncludeTags,
		IncludeIds:        options.Options.IncludeIds,
		ExcludeIds:        options.Options.ExcludeIds,
		Severities:        options.Options.Severities,
		ExcludeSeverities: options.Options.ExcludeSeverities,
		Protocols:         options.Options.Protocols,
		ExcludeProtocols:  options.Options.ExcludeProtocols,
		IncludeConditions: options.Options.IncludeConditions,
	})
	if err != nil {
		return nil, err
	}
	// IncludeTags is not an inclusion filter: it lifts the exclusion of the
	// same tags
	exclusions, err := templates.NewTagFilter(&templates.TagFilterConfig{
		ExcludeTags:      options.Options.ExcludeTags,
		IncludeTags:      options.Options.IncludeTags,
		ExcludeIds:       options.Options.ExcludeIds,
		ExcludeProtocols: options.Options.ExcludeProtocols,
	})
	if err != nil {
		return nil, err
	}
	pathFilter, pathErrs := filter.NewPathFilter(&filter.PathFilterConfig{
		IncludedTemplates: options.Options.IncludeTemplates,
		ExcludedTemplates: options.Options.ExcludedTemplates,
	}, options.Catalog)
	if pathErrs != nil {
		// an SDK caller builds the options without a logger, so report through
		// the package logger rather than dereferencing a nil one. Debug level,
		// like the index filter: the options can come from a config file that
		// outlived a templates update, and one stale entry would then print on
		// every scan.
		gologger.Debug().Msgf("Could not resolve a template path option for workflows: %s", pathErrs)
	}

	var configuredDomains []string
	if options != nil && options.Options != nil {
		configuredDomains = options.Options.RemoteTemplateDomainList
	}
	allowedDomains := config.EffectiveRemoteTemplateDomains(configuredDomains)
	var snapshots *utils.RemoteTemplateSnapshots
	if parser, ok := options.Parser.(*templates.Parser); ok && parser != nil && !options.DoNotCache {
		snapshots = parser.RemoteSnapshots(utils.RemoteTemplatePolicyKey(allowedDomains))
	}
	loader := &workflowLoader{
		pathFilter:     pathFilter,
		tagFilter:      tagFilter,
		exclusions:     exclusions,
		options:        options,
		parsed:         make(map[string]*templates.Template),
		allowedDomains: allowedDomains,
		remoteCatalog: utils.WithRemoteURLValidatorSnapshots(options.Catalog, func(rawURL string) error {
			return config.ValidateRemoteTemplateURL(rawURL, allowedDomains)
		}, snapshots),
	}
	loader.templatesDirectoryPaths = sync.OnceValue(loader.listTemplatesDirectory)
	return loader, nil
}

func (w *workflowLoader) listTemplatesDirectory() []string {
	includedTemplates, errs := w.options.Catalog.GetTemplatesPath([]string{config.DefaultConfig.TemplatesDirectory})
	for template, err := range errs {
		gologger.Error().Msgf("Could not find template '%s': %s", template, err)
	}
	return slices.Collect(maps.Keys(w.pathFilter.Match(includedTemplates)))
}

// parseTemplate returns the template at path, or nil if it does not parse.
// The parser is called outside the lock: parsing a workflow compiles it, which
// looks templates up by tag again on the same goroutine.
func (w *workflowLoader) parseTemplate(path string) *templates.Template {
	w.parsedMu.Lock()
	template, ok := w.parsed[path]
	w.parsedMu.Unlock()
	if ok {
		return template
	}

	value, err := w.options.Parser.ParseTemplate(path, w.options.Catalog)
	template, _ = value.(*templates.Template)
	if err != nil {
		template = nil
	}
	w.parsedMu.Lock()
	w.parsed[path] = template
	w.parsedMu.Unlock()
	return template
}

func (w *workflowLoader) GetTemplatePathsByTags(templateTags []string, noValidate bool) []string {
	var loadedTemplates []string
	for _, path := range w.templatesDirectoryPaths() {
		// the step's tags select the templates and the filters then decide
		// which of them load, as for the templates of a template step
		template := w.parseTemplate(path)
		if template == nil || !selectedByTags(template, templateTags) {
			continue
		}
		if matched, _ := templates.MatchLoadFilters(template, path, w.filters(noValidate), nil); matched {
			loadedTemplates = append(loadedTemplates, path)
		}
	}
	return loadedTemplates
}

// selectedByTags reports whether a workflow step that selects templates by
// tags selects template, which it does when template has one of tags.
// Workflows are never selected, as a workflow cannot run as a step.
func selectedByTags(template *templates.Template, tags []string) bool {
	if len(template.Workflows) > 0 {
		return false
	}
	return slices.ContainsFunc(template.Info.Tags.ToSlice(), func(tag string) bool {
		return slices.Contains(tags, tag)
	})
}

func (w *workflowLoader) allowedRemoteDomains() []string {
	if w != nil && len(w.allowedDomains) > 0 {
		return w.allowedDomains
	}
	var configured []string
	if w != nil && w.options != nil && w.options.Options != nil {
		configured = w.options.Options.RemoteTemplateDomainList
	}
	return config.EffectiveRemoteTemplateDomains(configured)
}

// RemoteCatalog returns the loader's execution-local validating catalog so
// workflow compilation uses the same remote response snapshots and redirect
// allowlist that workflow filtering accepted.
func (w *workflowLoader) RemoteCatalog() catalog.Catalog {
	return w.remoteCatalog
}

// MatchesRemoteTemplateDomains reports whether the loader's validating catalog
// was bound to the exact effective domain allowlist.
func (w *workflowLoader) MatchesRemoteTemplateDomains(allowedDomains []string) bool {
	return slices.Equal(w.allowedRemoteDomains(), allowedDomains)
}

func (w *workflowLoader) GetTemplatePaths(templatesList []string, noValidate bool) []string {
	allowedDomains := w.allowedRemoteDomains()
	filteredList := make([]string, 0, len(templatesList))
	for _, entry := range templatesList {
		if strings.Contains(entry, urlutil.SchemeSeparator) {
			if err := config.ValidateRemoteTemplateStepURL(entry, allowedDomains); err != nil {
				gologger.Error().Msgf("Could not find template '%s': %s", entry, err)
				continue
			}
		}
		filteredList = append(filteredList, entry)
	}
	if len(filteredList) == 0 {
		return nil
	}

	includedTemplates, errs := w.options.Catalog.GetTemplatesPath(filteredList)
	for template, err := range errs {
		gologger.Error().Msgf("Could not find template '%s': %s", template, err)
	}
	templatesPathMap := w.pathFilter.Match(includedTemplates)

	loadedTemplates := make([]string, 0, len(templatesPathMap))
	loadCatalog := catalog.Catalog(w.remoteCatalog)
	for templatePath := range templatesPathMap {
		matched, err := w.options.Parser.LoadTemplate(templatePath, w.filters(noValidate), nil, loadCatalog)
		if err != nil && !matched {
			gologger.Warning().Msg(err.Error())
		} else if matched {
			loadedTemplates = append(loadedTemplates, templatePath)
		}
	}
	return loadedTemplates
}

// filters returns the filters that decide which templates a workflow step
// loads. With noValidate, set for a step whose subtemplates loaded, only the
// exclusions apply: the step must load for its subtemplates to run, but an
// excluded template never runs. Excluded severities do not apply either: a
// step with subtemplates does not report its own results, so excluding its
// severity would only keep its subtemplates from running. A late
// out-of-band (interactsh) match of the step is the exception: it is
// reported whatever its severity, as with -s.
func (w *workflowLoader) filters(noValidate bool) *templates.TagFilter {
	if noValidate {
		return w.exclusions
	}
	return w.tagFilter
}
