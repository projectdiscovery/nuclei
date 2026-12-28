package templates

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	yamlutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
)

type Parser struct {
	ShouldValidate bool
	NoStrictSyntax bool

	// parsedTemplatesCache stores clean parsed template structures used for
	// validation, filtering, and engine-local compilation. Entries also retain
	// source bytes when they exactly match the parsed structure.
	parsedTemplatesCache *Cache

	// compiledTemplatesCache stores fully compiled templates with all protocol
	// requests.
	// This cache contains references to heap objects and should be purged when
	// no longer needed.
	compiledTemplatesCache *Cache

	compiledTemplatesLoadGroup singleflight.Group

	// remoteSnapshots holds accepted remote template responses per validation
	// policy so stores sharing this parser avoid refetching the same URL.
	remoteSnapshots map[string]*utils.RemoteTemplateSnapshots

	sync.Mutex
}

func NewParser() *Parser {
	p := &Parser{
		parsedTemplatesCache:   NewCache(),
		compiledTemplatesCache: NewCache(),
	}

	return p
}

func NewParserWithParsedCache(cache *Cache) *Parser {
	return &Parser{
		parsedTemplatesCache:   cache,
		compiledTemplatesCache: NewCache(),
	}
}

// NewExecutionParser creates a parser for one engine execution. Parsed template
// data is shared with the long-lived parent, while compiled templates remain
// private because they retain execution-specific options and mutable state.
func NewExecutionParser(parent *Parser) *Parser {
	if parent == nil {
		return NewParser()
	}

	parent.Lock()
	defer parent.Unlock()

	return &Parser{
		ShouldValidate:         parent.ShouldValidate,
		NoStrictSyntax:         parent.NoStrictSyntax,
		parsedTemplatesCache:   parent.parsedTemplatesCache,
		compiledTemplatesCache: NewCache(),
	}
}

// Purge clears the parsed and compiled template caches. It should be called
// when the parser is no longer needed (e.g. on engine Close) so a long-running
// embedder does not retain every compiled template (a heap-heavy object) for
// the entire process lifetime.
func (p *Parser) Purge() {
	p.Lock()
	defer p.Unlock()
	p.parsedTemplatesCache.Purge()
	p.compiledTemplatesCache.Purge()
	p.remoteSnapshots = nil
}

// RemoteSnapshots returns the remote template snapshot store shared by all
// callers using this parser under the same validation policy.
func (p *Parser) RemoteSnapshots(policyKey string) *utils.RemoteTemplateSnapshots {
	p.Lock()
	defer p.Unlock()
	if p.remoteSnapshots == nil {
		p.remoteSnapshots = make(map[string]*utils.RemoteTemplateSnapshots)
	}
	snapshots, ok := p.remoteSnapshots[policyKey]
	if !ok {
		snapshots = &utils.RemoteTemplateSnapshots{}
		p.remoteSnapshots[policyKey] = snapshots
	}
	return snapshots
}

// PurgeCompiled releases execution-specific compiled templates without
// clearing parsed template data that may be shared by other executions.
func (p *Parser) PurgeCompiled() {
	p.Lock()
	defer p.Unlock()
	p.compiledTemplatesCache.Purge()
}

// Cache returns the parsed templates cache
func (p *Parser) Cache() *Cache {
	return p.parsedTemplatesCache
}

// CompiledCache returns the compiled templates cache
func (p *Parser) CompiledCache() *Cache {
	return p.compiledTemplatesCache
}

func (p *Parser) ParsedCount() int {
	p.Lock()
	defer p.Unlock()
	return p.parsedTemplatesCache.count()
}

func (p *Parser) CompiledCount() int {
	p.Lock()
	defer p.Unlock()
	return len(p.compiledTemplatesCache.items.Map)
}

func checkOpenFileError(err error) bool {
	if err != nil && strings.Contains(err.Error(), "too many open files") {
		panic(err)
	}
	return false
}

// LoadTemplate returns true if the template is valid and matches the filtering criteria.
func (p *Parser) LoadTemplate(templatePath string, t any, extraTags []string, catalog catalog.Catalog) (bool, error) {
	tagFilter, ok := t.(*TagFilter)
	if !ok {
		panic("not a *TagFilter")
	}
	t, templateParseError := p.ParseTemplate(templatePath, catalog)
	if templateParseError != nil {
		checkOpenFileError(templateParseError)
		return false, errkit.Newf("Could not load template %s: %s", templatePath, templateParseError)
	}
	template, ok := t.(*Template)
	if !ok {
		panic("not a template")
	}

	return MatchLoadFilters(template, templatePath, tagFilter, extraTags)
}

// MatchLoadFilters applies the checks LoadTemplate runs after parsing, so a
// caller holding parsed templates can filter them without parsing again.
func MatchLoadFilters(template *Template, templatePath string, tagFilter *TagFilter, extraTags []string) (bool, error) {
	if len(template.Workflows) > 0 {
		return false, nil
	}

	validationError := validateTemplateMandatoryFields(template)
	if validationError != nil {
		stats.Increment(TemplateSyntaxErrorStats)
		return false, errkit.Newf("Could not load template %s: %s", templatePath, validationError)
	}

	ret, err := isTemplateInfoMetadataMatch(tagFilter, template, extraTags)
	if err != nil {
		checkOpenFileError(err)
		return ret, errkit.Newf("Could not load template %s: %s", templatePath, err)
	}
	// if template loaded then check the template for optional fields to add warnings
	if ret {
		validationWarning := validateTemplateOptionalFields(template)
		if validationWarning != nil {
			stats.Increment(TemplateSyntaxWarningStats)
			checkOpenFileError(validationWarning)
			return ret, errkit.Newf("Could not load template %s: %s", templatePath, validationWarning)
		}
	}
	return ret, nil
}

// ParseTemplate parses a template and returns a *templates.Template structure
func (p *Parser) ParseTemplate(templatePath string, catalog catalog.Catalog) (any, error) {
	if utils.ShouldBypassTemplateCache(templatePath, catalog) {
		return p.parseTemplate(templatePath, catalog)
	}

	cached, _, err := p.parsedTemplatesCache.HasForSyntax(templatePath, p.NoStrictSyntax)
	if cached != nil && !fileutil.FileExists(templatePath) {
		// A source without local bytes has nothing on disk to compare against.
		return cached, err
	}

	// Coalesce concurrent reads and parses of the same source. For a local file,
	// stat data alone cannot justify reusing parsed metadata: the loader applies
	// tag and severity filters before compilation checks the source.
	key := fmt.Sprintf("%t:%s", p.NoStrictSyntax, templatePath)
	loaded, loadErr, _ := p.parsedTemplatesCache.loads.Do(key, func() (any, error) {
		cached, raw, cachedErr := p.parsedTemplatesCache.HasForSyntax(templatePath, p.NoStrictSyntax)

		source, err := readTemplateSource(templatePath, catalog)
		if err != nil {
			return nil, err
		}
		// An entry without source bytes was parsed from expanded content, which
		// also comes from included files this file does not describe. Reuse it
		// only when its bytes are the file's own and unchanged.
		if cached != nil && len(raw) > 0 && bytes.Equal(source, raw) {
			return cached, cachedErr
		}
		return p.parseTemplateData(templatePath, source, true)
	})
	return loaded, loadErr
}

func readTemplateSource(templatePath string, catalog catalog.Catalog) ([]byte, error) {
	reader, err := utils.ReaderFromPathOrURL(templatePath, catalog)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	return io.ReadAll(reader)
}

// parseTemplate parses a source the cache does not serve, such as a remote
// template. A bypassed source reuses the snapshot the run already took, and a
// source read here is kept as the snapshot the rest of the run verifies
// against.
func (p *Parser) parseTemplate(templatePath string, catalog catalog.Catalog) (any, error) {
	bypassCache := utils.ShouldBypassTemplateCache(templatePath, catalog)
	var sourceData []byte
	if bypassCache {
		if snapStore, ok := catalog.(utils.RemoteTemplateSnapshotStore); ok {
			if cached, found := snapStore.GetRemoteTemplateSnapshot(templatePath); found {
				sourceData = cached
			}
		}
	}
	if sourceData == nil {
		read, err := readTemplateSource(templatePath, catalog)
		if err != nil {
			return nil, err
		}
		sourceData = read
		if bypassCache {
			if snapStore, ok := catalog.(utils.RemoteTemplateSnapshotStore); ok {
				sourceData = snapStore.SetRemoteTemplateSnapshot(templatePath, sourceData)
			}
		}
	}
	return p.parseTemplateData(templatePath, sourceData, false)
}

func (p *Parser) parseTemplateData(templatePath string, sourceData []byte, cache bool) (any, error) {
	var err error

	data := sourceData
	cacheSource := true
	// set when the file as written carries an include directive: the parsed
	// template then describes content the file does not hold, so a cache keyed on
	// the file, such as the metadata index, cannot store it
	carriesDirective := false

	// For local YAML files, check if preprocessing is needed.
	if fileutil.FileExists(templatePath) && config.GetTemplateFormatFromExt(templatePath) == config.YAML {
		data, err = yamlutil.PreProcess(data, templatePath)
		if err != nil {
			return nil, err
		}

		// A source that carries a directive is never cached: the parse describes
		// content the file does not hold, and an included file can change without
		// the template changing, so those bytes cannot answer for the parse and the
		// entry is read again instead. A directive that names a file which is not
		// there is reported by preprocessing above, so a parse never goes ahead
		// with the directive still in the document.
		carriesDirective = yamlutil.HasIncludes(sourceData)
		cacheSource = bytes.Equal(data, sourceData) && !carriesDirective
	} else if config.GetTemplateFormatFromExt(templatePath) == config.YAML && yamlutil.HasIncludes(data) {
		// A template that is not a local file is never preprocessed: a directive names
		// a file beside the template, and a URL has no directory to resolve it against.
		// Left alone the directive is a comment, and the template loads without the
		// payloads or matchers it asked for, so it is refused instead.
		return nil, fmt.Errorf("template %s is not a local file, so its include directive cannot be expanded", templatePath)
	}

	template := &Template{}

	switch config.GetTemplateFormatFromExt(templatePath) {
	case config.JSON:
		data = bytes.TrimPrefix(data, utf8BOM)
		if p.NoStrictSyntax {
			err = json.NewDecoder(bytes.NewReader(data)).Decode(template)
		} else {
			err = template.unmarshalJSONStrict(data)
		}
	case config.YAML:
		if p.NoStrictSyntax {
			err = yamlutil.Unmarshal(data, template)
		} else {
			err = yamlutil.UnmarshalStrict(data, template)
		}
	default:
		err = fmt.Errorf("failed to identify template format expected JSON or YAML but got %v", templatePath)
	}
	if err != nil {
		return nil, err
	}

	// set after the decode: unmarshalling the source into the template resets the
	// value, so it is written once the template holds the parsed file
	template.ExpandedIncludes = carriesDirective

	if !cache {
		return template, nil
	}

	// A source whose directives are expanded is not settled: the next parse
	// expands it again, so neither the raw bytes nor the template are cached, and
	// metadata read from an include that has since changed cannot come back from
	// here. A source that is not a local YAML file keeps its directives as
	// comments, so it is cached as before.
	expandsIncludes := yamlutil.HasIncludes(sourceData) &&
		fileutil.FileExists(templatePath) && config.GetTemplateFormatFromExt(templatePath) == config.YAML
	if expandsIncludes {
		// a listing of the templates has to find this one, so it is stored; a
		// parse does not get it back, so the directive is expanded again
		p.parsedTemplatesCache.StoreUnsettledForSyntax(templatePath, template, sourceData, nil, p.NoStrictSyntax)
	} else if cacheSource {
		p.parsedTemplatesCache.StoreForSyntax(templatePath, template, sourceData, nil, p.NoStrictSyntax)
	} else {
		// The parse came from data the source was expanded into, so these bytes
		// cannot rebuild it and are not kept: the entry is read again instead of
		// being compared with the file that was expanded.
		p.parsedTemplatesCache.StoreForSyntax(templatePath, template, nil, nil, p.NoStrictSyntax)
	}

	return template, nil
}

// LoadWorkflow returns true if the workflow is valid and matches the filtering criteria.
func (p *Parser) LoadWorkflow(templatePath string, catalog catalog.Catalog) (bool, error) {
	t, templateParseError := p.ParseTemplate(templatePath, catalog)
	if templateParseError != nil {
		return false, templateParseError
	}

	template, ok := t.(*Template)
	if !ok {
		panic("not a template")
	}

	if len(template.Workflows) > 0 {
		if validationError := validateTemplateMandatoryFields(template); validationError != nil {
			stats.Increment(TemplateSyntaxErrorStats)
			return false, validationError
		}
		return true, nil
	}

	return false, nil
}
