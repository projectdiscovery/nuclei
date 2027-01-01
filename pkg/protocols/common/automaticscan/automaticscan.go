package automaticscan

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/logrusorgru/aurora/v4"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/automaticscan/techgraph"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/useragent"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	syncutil "github.com/projectdiscovery/utils/sync"
	unitutils "github.com/projectdiscovery/utils/unit"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

const (
	mappingFilename = "wappalyzer-mapping.yml"
	maxDefaultBody  = 4 * unitutils.Mega
)

// Options contains configuration options for automatic scan service
type Options struct {
	ExecuterOpts *protocols.ExecutorOptions
	Store        *loader.Store
	Engine       *core.Engine
	Target       provider.InputProvider
}

// Service is a service for automatic scan execution
type Service struct {
	opts               *protocols.ExecutorOptions
	store              *loader.Store
	engine             *core.Engine
	target             provider.InputProvider
	wappalyzer         *wappalyzer.Wappalyze
	httpclient         *retryablehttp.Client
	templateDirs       []string // root Template Directories
	technologyMappings map[string]string
	techTemplates      []*templates.Template
	ServiceOpts        Options
	hasResults         *atomic.Bool

	// tech-graph based selection (automatic scan v2). When selector is nil the
	// service falls back to the legacy tag-overlap selection.
	selector     *techgraph.Selector
	tier         techgraph.Tier
	universe     map[string]*templates.Template
	universeErr  error
	universeOnce sync.Once
}

// New takes options and returns a new automatic scan service
func New(opts Options) (*Service, error) {
	wappalyzer, err := wappalyzer.New()
	if err != nil {
		return nil, err
	}

	// load extra mapping from nuclei-templates for normalization
	var mappingData map[string]string
	mappingFile := filepath.Join(config.DefaultConfig.GetTemplateDir(), mappingFilename)
	if file, err := os.Open(mappingFile); err == nil {
		_ = yaml.NewDecoder(file).Decode(&mappingData)
		_ = file.Close()
	}
	if opts.ExecuterOpts.Options.Verbose {
		gologger.Verbose().Msgf("Normalized mapping (%d): %v\n", len(mappingData), mappingData)
	}

	// get template directories
	templateDirs, err := getTemplateDirs(opts)
	if err != nil {
		return nil, err
	}

	// load tech detect templates
	techDetectTemplates, err := LoadTemplatesWithTags(opts, templateDirs, []string{"tech", "detect", "favicon"}, true)
	if err != nil {
		return nil, err
	}

	// Wappalyzer fingerprinting is a stateless GET reused across every target.
	// Disable the cookie jar to avoid retaining cross-target state and the
	// associated memory growth from a long-lived shared client.
	httpclient, err := httpclientpool.Get(opts.ExecuterOpts.Options, &httpclientpool.Configuration{
		DisableCookie: true,
	}, "")
	if err != nil {
		return nil, errors.Wrap(err, "could not get http client")
	}
	service := &Service{
		opts:               opts.ExecuterOpts,
		store:              opts.Store,
		engine:             opts.Engine,
		target:             opts.Target,
		wappalyzer:         wappalyzer,
		templateDirs:       templateDirs, // fix this
		httpclient:         httpclient,
		technologyMappings: mappingData,
		techTemplates:      techDetectTemplates,
		ServiceOpts:        opts,
		hasResults:         &atomic.Bool{},
	}
	tier, err := techgraph.ParseTier(opts.ExecuterOpts.Options.AutomaticScanCoverage)
	if err != nil {
		return nil, err
	}
	service.tier = tier

	// load the embedded tech-graph for v2 selection; on failure we silently fall
	// back to legacy tag-overlap so behaviour never regresses.
	if graph, err := techgraph.Embedded(); err == nil {
		service.selector = techgraph.NewSelector(graph)
	} else {
		gologger.Warning().Msgf("automatic scan: tech-graph unavailable, using legacy selection: %s", err)
	}

	return service, nil
}

// Close closes the service
func (s *Service) Close() bool {
	return s.hasResults.Load()
}

// Execute automatic scan on each target with -bs host concurrency
func (s *Service) Execute(ctx context.Context) error {
	gologger.Info().Msgf("Executing Automatic scan on %d target[s]", s.target.Count())
	if s.opts.Progress != nil {
		s.opts.Progress.AddToTotal(utils.SaturatingMulInt64(int64(getRequestCount(s.techTemplates)), s.target.Count()))
	}
	// setup host concurrency
	// syncutil.New rejects a size below 1, so a -bs below 1 scans one host at a time.
	bulkSize := max(s.opts.Options.BulkSize, 1)

	sg, err := syncutil.New(syncutil.WithSize(bulkSize)) //nolint:varnamelen // sg names the group throughout
	if err != nil {
		return err
	}
	s.target.Iterate(func(value *contextargs.MetaInput) bool {
		select {
		case <-ctx.Done():
			return false
		default:
		}
		if err := sg.AddWithContext(ctx); err != nil {
			return false
		}
		go func(input *contextargs.MetaInput) {
			defer sg.Done()
			s.executeAutomaticScanOnTarget(ctx, input)
		}(value)
		return true
	})
	sg.Wait()
	return ctx.Err()
}

// executeAutomaticScanOnTarget executes automatic scan on given target
func (s *Service) executeAutomaticScanOnTarget(ctx context.Context, input *contextargs.MetaInput) {
	// get tags using wappalyzer
	tagsFromWappalyzer := s.getTagsUsingWappalyzer(input)
	// get tags using detection templates
	tagsFromDetectTemplates, matched := s.getTagsUsingDetectionTemplates(ctx, input)
	if matched > 0 {
		s.hasResults.Store(true)
	}

	// create combined final tags
	finalTags := []string{}
	for _, tags := range append(tagsFromWappalyzer, tagsFromDetectTemplates...) {
		if stringsutil.EqualFoldAny(tags, "tech", "waf", "favicon", "detect") {
			continue
		}
		finalTags = append(finalTags, tags)
	}
	finalTags = sliceutil.Dedupe(finalTags)

	gologger.Info().Msgf("Found %d tags and %d matches on detection templates on %v [wappalyzer: %d, detection: %d]\n", len(finalTags), matched, input.Input, len(tagsFromWappalyzer), len(tagsFromDetectTemplates))

	// also include any extra tags passed by user
	finalTags = append(finalTags, s.opts.Options.Tags...)
	finalTags = sliceutil.Dedupe(finalTags)

	// Lean has no baseline, so an empty signal set has nothing to run. Balanced
	// and thorough still run the tech-agnostic baseline.
	if len(finalTags) == 0 && (s.selector == nil || s.tier == techgraph.TierLean) {
		gologger.Warning().Msgf("Skipping automatic scan since no tags were found on %v\n", input.Input)
		return
	}
	if s.opts.Options.VerboseVerbose {
		gologger.Print().Msgf("Final tags identified for %v: %+v\n", input.Input, finalTags)
	}

	var finalTemplates []*templates.Template
	if s.selector != nil {
		finalTemplates = s.selectWithGraph(input, finalTags)
	} else {
		var err error
		finalTemplates, err = LoadTemplatesWithTags(s.ServiceOpts, s.templateDirs, finalTags, false)
		if err != nil {
			gologger.Error().Msgf("%v Error loading templates: %s\n", input.Input, err)
			return
		}
	}
	if len(finalTemplates) == 0 {
		gologger.Warning().Msgf("Skipping automatic scan since no templates were selected on %v\n", input.Input)
		return
	}
	gologger.Info().Msgf("Executing %d templates on %v", len(finalTemplates), input.Input)
	eng := core.New(s.opts.Options)
	execOptions := s.opts.Copy()
	if s.opts.Progress != nil {
		s.opts.Progress.AddToTotal(int64(getRequestCount(finalTemplates)))
		execOptions.Progress = &sharedProgress{Progress: s.opts.Progress}
	}
	eng.SetExecuterOptions(execOptions)

	tmp := eng.ExecuteScanWithOpts(ctx, finalTemplates, provider.NewSimpleInputProviderWithUrls(s.opts.Options.ExecutionId, input.Input), true)
	s.hasResults.Store(tmp.Load())
}

// ensureUniverse lazily loads every selectable template once and indexes it by
// id. This is the pool from which graph-based selection draws (precise + fuzzy),
// avoiding a per-target loader pass.
func (s *Service) ensureUniverse() (map[string]*templates.Template, error) {
	s.universeOnce.Do(func() {
		all, err := s.store.LoadTemplates(s.templateDirs)
		if err != nil {
			s.universeErr = err
			return
		}
		s.universe = make(map[string]*templates.Template, len(all))
		for _, t := range all {
			if t != nil {
				s.universe[t.ID] = t
			}
		}
	})
	return s.universe, s.universeErr
}

// selectWithGraph resolves detected signals to a precise fire-set via the
// tech-graph, augmented (except at the lean tier) by legacy tag-overlap for any
// signals not present in the graph, so recall never falls below legacy behaviour.
func (s *Service) selectWithGraph(input *contextargs.MetaInput, finalTags []string) []*templates.Template {
	universe, err := s.ensureUniverse()
	if err != nil || len(universe) == 0 {
		if len(finalTags) == 0 {
			return nil
		}
		if err != nil {
			gologger.Warning().Msgf("automatic scan: template load failed, using tag selection: %s", err)
		}
		tpls, loadErr := LoadTemplatesWithTags(s.ServiceOpts, s.templateDirs, finalTags, false)
		if loadErr != nil {
			gologger.Error().Msgf("%v Error loading templates: %s\n", input.Input, loadErr)
			return nil
		}
		return tpls
	}

	techIDs, unresolved := s.selector.Resolve(finalTags)
	selected := map[string]*templates.Template{}

	graph := 0
	for _, id := range s.selector.FireSet(s.tier, techIDs) {
		if t, ok := universe[id]; ok {
			selected[id] = t
			graph++
		}
	}

	added := 0
	if s.tier != techgraph.TierLean && len(techIDs) > 0 {
		candidates := make([]techgraph.Candidate, 0, len(universe))
		for id, t := range universe {
			if _, ok := selected[id]; ok {
				continue
			}
			candidates = append(candidates, techgraph.Candidate{
				ID:       id,
				Tags:     t.Info.Tags.ToSlice(),
				Category: candidateCategory(t.Path),
			})
		}
		for _, id := range s.selector.AbsentDependents(techIDs, candidates) {
			if t, ok := universe[id]; ok {
				selected[id] = t
				added++
			}
		}
		// A -t template outside the templates directory is not a graph member,
		// and AbsentDependents skips short and multi-tech tags, so it is
		// selected by plain tag overlap with the detected tags as on the
		// legacy path.
		detected := make(map[string]struct{}, len(finalTags))
		for _, tag := range finalTags {
			detected[strings.ToLower(tag)] = struct{}{}
		}
		for _, c := range candidates {
			if c.Category != "custom" {
				continue
			}
			if _, ok := selected[c.ID]; ok {
				continue
			}
			for _, tag := range c.Tags {
				if _, ok := detected[strings.ToLower(tag)]; ok {
					selected[c.ID] = universe[c.ID]
					added++
					break
				}
			}
		}
	}

	// Tags the user passed with -tags select by tag overlap as on the legacy
	// path, whatever the tier, since Resolve drops generic ones such as cve.
	var fuzzyTags []string
	if s.tier != techgraph.TierLean {
		fuzzyTags = append(fuzzyTags, unresolved...)
	}
	fuzzyTags = append(fuzzyTags, s.opts.Options.Tags...)

	fuzzy := 0
	if len(fuzzyTags) > 0 {
		want := map[string]struct{}{}
		for _, tag := range fuzzyTags {
			want[strings.ToLower(tag)] = struct{}{}
		}
		for id, t := range universe {
			if _, ok := selected[id]; ok {
				continue
			}
			for _, tag := range t.Info.Tags.ToSlice() {
				if _, ok := want[strings.ToLower(tag)]; ok {
					selected[id] = t
					fuzzy++
					break
				}
			}
		}
	}

	out := make([]*templates.Template, 0, len(selected))
	for _, t := range selected {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })

	if s.opts.Options.VerboseVerbose {
		gologger.Print().Msgf("%v selection [tier=%s]: %d techs, %d graph + %d new + %d fuzzy = %d templates\n",
			input.Input, s.tier, len(techIDs), graph, added, fuzzy, len(out))
	}

	if !s.opts.Options.DisableClustering {
		// ClusterTemplates writes the cluster id into the first template's
		// requests, so it must not run on the universe shared by every target.
		if fresh := s.reloadTemplates(out); len(fresh) > 0 {
			out, _, _ = templates.ClusterTemplates(fresh, s.opts)
		}
	}
	return out
}

// reloadTemplates parses the selected templates again so that clustering works
// on instances owned by this target, as the legacy path does. It returns nil
// when they can't all be loaded, and the caller runs them unclustered.
func (s *Service) reloadTemplates(selected []*templates.Template) []*templates.Template {
	if s.store == nil || len(selected) == 0 {
		return nil
	}
	paths := make([]string, 0, len(selected))
	for _, t := range selected {
		if t.Path == "" {
			return nil
		}
		paths = append(paths, t.Path)
	}
	fresh, err := s.store.LoadTemplates(paths)
	if err != nil || len(fresh) != len(selected) {
		return nil
	}
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].ID < fresh[j].ID })
	return fresh
}

// candidateCategory is categoryFromPath, except that a template passed with -t
// outside the templates directory, even under a protocol folder, counts as
// "custom" so that its tags can still link it to a detected tech.
func candidateCategory(path string) string {
	root := filepath.Clean(config.DefaultConfig.GetTemplateDir())
	if rel, err := filepath.Rel(root, filepath.Clean(path)); err != nil || strings.HasPrefix(rel, "..") {
		return "custom"
	}
	return categoryFromPath(path)
}

type sharedProgress struct {
	progress.Progress
}

func (p *sharedProgress) Init(hostCount int64, rulesCount int, requestCount int64) {}

// categoryFromPath returns the nuclei category directory for a template path
// (http/cves/2024/x.yaml -> cves). An empty result means the category is unknown
// and the template is not eligible for the post-graph supplement.
func categoryFromPath(path string) string {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i, part := range parts {
		switch part {
		case "http", "network", "dns", "ssl", "file", "headless", "javascript", "code", "cloud", "dast":
			if i+1 < len(parts) {
				return parts[i+1]
			}
		}
	}
	return ""
}

// getTagsUsingWappalyzer returns tags using wappalyzer by fingerprinting target
// and utilizing the mapping data
func (s *Service) getTagsUsingWappalyzer(input *contextargs.MetaInput) []string {
	req, err := retryablehttp.NewRequest(http.MethodGet, input.Input, nil)
	if err != nil {
		return nil
	}
	userAgent := useragent.PickRandom()
	req.Header.Set("User-Agent", userAgent.Raw)

	resp, err := s.httpclient.Do(req)
	if err != nil {
		return nil
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDefaultBody))
	if err != nil {
		return nil
	}

	// fingerprint headers and body
	fingerprints := s.wappalyzer.Fingerprint(resp.Header, data)
	normalized := make(map[string]struct{})
	for k := range fingerprints {
		normalized[normalizeAppName(k)] = struct{}{}
	}
	gologger.Verbose().Msgf("Found %d fingerprints for %s\n", len(normalized), input.Input)

	// normalize fingerprints using mapping data
	for k := range normalized {
		// Replace values with mapping data
		if value, ok := s.technologyMappings[k]; ok {
			delete(normalized, k)
			normalized[value] = struct{}{}
		}
	}
	// more post processing
	items := make([]string, 0, len(normalized))
	for k := range normalized {
		if strings.Contains(k, " ") {
			parts := strings.Split(strings.ToLower(k), " ")
			items = append(items, parts...)
		} else {
			items = append(items, strings.ToLower(k))
		}
	}
	return sliceutil.Dedupe(items)
}

// getTagsUsingDetectionTemplates returns tags using detection templates
func (s *Service) getTagsUsingDetectionTemplates(ctx context.Context, input *contextargs.MetaInput) ([]string, int) {
	ctxArgs := contextargs.NewWithInput(ctx, input.Input)

	// execute tech detection templates on target
	tags := map[string]struct{}{}
	m := &sync.Mutex{}
	// syncutil.New rejects a size below 1, so a -c below 1 runs one template at a time.
	templateThreads := max(s.opts.Options.TemplateThreads, 1)

	sg, err := syncutil.New(syncutil.WithSize(templateThreads)) //nolint:varnamelen // sg names the group throughout
	if err != nil {
		gologger.Error().Msgf("Could not create detection template group for %v: %s\n", input.Input, err)

		return nil, 0
	}
	counter := atomic.Uint32{}

	for _, t := range s.techTemplates {
		if err := sg.AddWithContext(ctx); err != nil {
			break
		}
		go func(template *templates.Template) {
			defer sg.Done()
			ctx := scan.NewScanContext(ctx, ctxArgs)
			ctx.OnResult = func(event *output.InternalWrappedEvent) {
				if event == nil {
					return
				}
				if event.HasOperatorResult() {
					// match found
					// find unique tags
					m.Lock()
					collectTags(event, template, tags)
					m.Unlock()
					_ = counter.Add(1)

					// TBD: should we show or hide tech detection results? what about matcher-status flag?
					_ = writer.WriteResult(event, s.opts.Output, s.opts.Progress, s.opts.IssuesClient)
				}
			}

			_, err := template.Executer.ExecuteWithResults(ctx)
			if err != nil {
				gologger.Verbose().Msgf("[%s] error executing template: %s\n", aurora.BrightYellow(template.ID), err)
				return
			}
		}(t)
	}
	sg.Wait()
	return mapsutil.GetKeys(tags), int(counter.Load())
}

// tagNamesTemplate reports whether tag is one of the words the template's id or
// name is built from. A substring test is not enough: the tag "go" is a substring
// of "django-detect", so a Django target was handed every Go template too. The
// tag has to match whole words, and a multi-word tag has to match consecutive
// ones, so "apache tomcat" still names "apache-tomcat-detect".
func tagNamesTemplate(id, name, tag string) bool {
	tagWords := splitWords(tag)
	if len(tagWords) == 0 {
		return false
	}
	for _, source := range []string{id, name} {
		words := splitWords(source)
		for i := 0; i+len(tagWords) <= len(words); i++ {
			if slices.EqualFunc(words[i:i+len(tagWords)], tagWords, wordNamesTag) {
				return true
			}
		}
	}
	return false
}

// wordNamesTag reports whether a template word carries the tag word: equal to
// it, or starting with it when the rest is only digits (apache2) or the tag word
// is long enough to be a product (springboot, monstracms) rather than a short
// string found inside another word (go in gotosocial, ai in openai).
func wordNamesTag(word, tagWord string) bool {
	if word == tagWord {
		return true
	}
	rest, ok := strings.CutPrefix(word, tagWord)
	if !ok {
		return false
	}
	if strings.Trim(rest, "0123456789") == "" {
		return true
	}
	letters := 0
	for _, r := range tagWord {
		if r >= 'a' && r <= 'z' {
			letters++
		}
	}
	return letters >= 5
}

// splitWords lowercases s and splits it into its alphanumeric words.
func splitWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

// roleTags name a template's role or protocol rather than the product it
// detects. They say nothing about the target, so they never select templates.
var roleTags = map[string]struct{}{
	"tech": {}, "waf": {}, "favicon": {}, "detect": {},
	// a CVE id names the bug a template looks for, not the product: a template
	// called CVE-2026-28318 carries cve without the target being "cve"
	"cve": {},
}

// collectTags records what one detection template matched on a target: every
// matcher name it reported, and the tags that name the product the template is
// for.
//
// A tech template reports the product it found as a matcher name, so the names
// are collected for every match. The tags need the filter below: a template
// carries protocol and severity tags too (js, detect, network), and those say
// nothing about the target.
func collectTags(event *output.InternalWrappedEvent, template *templates.Template, tags map[string]struct{}) {
	if event == nil || event.OperatorsResult == nil {
		return
	}
	// A partial operator result keeps the names of the matchers that matched
	// before another one failed, and a synthetic failure event carries a result
	// of its own, so only a detection that succeeded selects templates.
	if !event.OperatorsResult.Matched {
		return
	}
	for name := range event.OperatorsResult.Matches {
		if name != "" {
			tags[name] = struct{}{}
		}
	}
	if template == nil {
		return
	}
	for _, result := range event.Results {
		if result == nil {
			continue
		}
		// The operator result holds the names of one block only, and a template
		// that matches in several blocks reports one result per block.
		if result.MatcherName != "" {
			tags[result.MatcherName] = struct{}{}
		}
		// A clustered detection reports the cluster wrapper as the template, so
		// the id and name have to come from the result: the wrapper is named
		// "cluster-" and has no name, and neither carries the product.
		id, name := template.ID, template.Info.Name
		if result.TemplateID != "" {
			id = result.TemplateID
		}
		if result.Info.Name != "" {
			name = result.Info.Name
		}
		// a tag is kept when the template's own id or name carries it, which is
		// the product the template is written for
		for _, tag := range result.Info.Tags.ToSlice() {
			if _, role := roleTags[strings.ToLower(tag)]; role {
				// a role tag names what the template does, not what it found
				continue
			}
			// The substring test only narrows what the word test picks, and the
			// case of the id does not decide it: "acme" is one of the words of
			// "Acme-Detect" whatever the file calls itself.
			if !strings.Contains(strings.ToLower(id), tag) && !strings.Contains(strings.ToLower(name), tag) {
				continue
			}
			if !tagNamesTemplate(id, name, tag) {
				continue
			}
			tags[tag] = struct{}{}
		}
	}
}

// normalizeAppName normalizes app name
func normalizeAppName(appName string) string {
	if strings.Contains(appName, ":") {
		if parts := strings.Split(appName, ":"); len(parts) == 2 {
			appName = parts[0]
		}
	}
	return strings.ToLower(appName)
}
