package runner

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/normalize"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/targetprofile"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// executeWithDetectedTech runs the tech templates first, then the rest with
// each target narrowed to the tech they detected on it, as a `tech` target
// line does: templates bound to an undetected product are skipped, every
// other template runs. A target nothing was detected on runs everything.
func (r *Runner) executeWithDetectedTech(executorOpts *protocols.ExecutorOptions, store *loader.Store, engine *core.Engine) (*atomic.Bool, error) {
	provider, ok := r.inputProvider.(interface {
		TargetProfiles() *targetprofile.Registry
	})
	if !ok || provider.TargetProfiles() == nil {
		return nil, errors.New("-auto-tech needs a target list")
	}
	var fingerprints, rest []*templates.Template
	for _, template := range store.Templates() {
		if slices.Contains(template.Info.Tags.ToSlice(), "tech") {
			fingerprints = append(fingerprints, template)
		} else {
			rest = append(rest, template)
		}
	}
	rest = append(rest, store.Workflows()...)
	if len(fingerprints) == 0 {
		r.Logger.Warning().Msgf("-auto-tech skips nothing: no templates tagged tech are loaded")
		return r.executeTemplatesInput(store, engine)
	}

	// both runs report to one progress, started for every template
	if executorOpts.Progress != nil {
		scanProgress := executorOpts.Progress
		executorOpts.Progress = &sharedRunProgress{Progress: scanProgress, templates: len(fingerprints) + len(rest)}
		defer func() { executorOpts.Progress = scanProgress }()
	}

	detected := newDetectedTech(fingerprints)
	engine.SetResultHook(detected.add)
	// unclustered, as a cluster writes its results without passing them to the
	// hook; requests clustering would merge are identical, so the shared
	// responses still send each once
	results := engine.ExecuteScanWithOpts(context.Background(), fingerprints, r.inputProvider, true)
	engine.SetResultHook(nil)

	profiles := provider.TargetProfiles()
	// -auto-tech cannot be combined with -resume, so a scan resuming this
	// checkpoint hashes the plain target list without the tech selection bound
	// below. Take that digest before BindTech narrows the profiles so the saved
	// positions still match the list the resumed scan iterates.
	r.savedInputsDigest()
	var bound, versioned int
	var bindErr error
	r.inputProvider.Iterate(func(input *contextargs.MetaInput) bool {
		tech, versions := detected.of(input)
		if len(tech) == 0 {
			return true
		}
		bound++
		if len(versions) > 0 {
			versioned++
		}
		bindErr = profiles.BindTech(input, tech, versions)
		return bindErr == nil
	})
	if bindErr != nil {
		return nil, bindErr
	}
	r.Logger.Info().Msgf("Detected tech on %d targets (a version on %d), skipping templates bound to other products there", bound, versioned)
	if len(rest) == 0 {
		return results, nil
	}
	profiles.Prepare(rest)
	if runs, requests := r.versionSkips(profiles, rest); runs > 0 {
		r.Logger.Info().Msgf("Skipping %d template runs (%d requests) where the detected version is outside the template's affected-versions", runs, requests)
	}
	executorOpts.TargetScope = profiles
	matched := engine.ExecuteScanWithOpts(context.Background(), rest, r.inputProvider, r.options.DisableClustering)
	results.CompareAndSwap(false, matched.Load())
	return results, nil
}

// versionSkips counts the template runs, and their requests, that profiles
// leave out only because of the detected version. Targets share selections,
// so each selection is checked once and counted per target. Self-contained
// templates run without a target selection, and an origin-scoped template
// runs once per origin and custom IP when no target there selects it.
func (r *Runner) versionSkips(profiles *targetprofile.Registry, tpls []*templates.Template) (runs, requests int) {
	var regular, originScoped []*templates.Template
	for _, template := range tpls {
		if template.SelfContained {
			continue
		}
		if template.IsOriginScoped() {
			originScoped = append(originScoped, template)
		} else {
			regular = append(regular, template)
		}
	}
	targets := make(map[*targetprofile.Selection]int)
	r.inputProvider.Iterate(func(input *contextargs.MetaInput) bool {
		if selection, ok := profiles.For(input).(*targetprofile.Selection); ok {
			targets[selection]++
		}
		return true
	})
	for selection, count := range targets {
		for _, template := range regular {
			if selection.SkipsForVersion(template.Path) {
				runs += count
				requests += count * template.TotalRequests
			}
		}
	}
	var skippedOrigin []*templates.Template
	for _, template := range originScoped {
		for selection := range targets {
			if selection.SkipsForVersion(template.Path) {
				skippedOrigin = append(skippedOrigin, template)
				break
			}
		}
	}
	if len(skippedOrigin) == 0 {
		return runs, requests
	}
	type originTarget struct {
		input     contextargs.MetaInput
		selection *targetprofile.Selection
	}
	var originTargets []originTarget
	r.inputProvider.Iterate(func(input *contextargs.MetaInput) bool {
		selection, _ := profiles.For(input).(*targetprofile.Selection)
		originTargets = append(originTargets, originTarget{
			input:     contextargs.MetaInput{Input: input.Input, CustomIP: input.CustomIP},
			selection: selection,
		})
		return true
	})
	for _, template := range skippedOrigin {
		type originState struct {
			runs    bool
			skipped bool
		}
		origins := make(map[string]*originState)
		for i := range originTargets {
			target := &originTargets[i]
			key, scoped := core.OriginScopeKey(template, &target.input)
			if !scoped {
				if target.selection != nil && target.selection.SkipsForVersion(template.Path) {
					runs++
					requests += template.TotalRequests
				}
				continue
			}
			state := origins[key]
			if state == nil {
				state = &originState{}
				origins[key] = state
			}
			if target.selection == nil || target.selection.Allows(template.Path) {
				state.runs = true
			} else if target.selection.SkipsForVersion(template.Path) {
				state.skipped = true
			}
		}
		for _, state := range origins {
			if state.skipped && !state.runs {
				runs++
				requests += template.TotalRequests
			}
		}
	}
	return runs, requests
}

// detectedTech collects, per target, the names the tech templates matched:
// matcher names (tech-detect reports products that way), declared products,
// and template ids without -detect. Extra names only select more templates.
// A result of a version extractor (see detectedVersions) also records that
// version for its names.
//
// An origin-scoped template runs once per origin, so what it detects is kept
// for the origin and applies to every target there.
type detectedTech struct {
	originScoped map[string]struct{}
	versionOnly  map[string]struct{}
	mu           sync.Mutex
	byTarget     map[detectedKey]*techFacts
	byOrigin     map[detectedKey]*techFacts
}

type detectedKey struct {
	input string
	ip    string
}

// techFacts are the names and versions detected on one target or origin. A
// name keeps every version detected for it; the target profile drops the
// ones that disagree once names are normalized, as "Tomcat" and "tomcat" are
// the same product.
type techFacts struct {
	names    []string
	versions map[string][]string
}

func (f *techFacts) addVersion(name, version string) {
	if f.versions == nil {
		f.versions = make(map[string][]string)
	}
	if !slices.Contains(f.versions[name], version) {
		f.versions[name] = append(f.versions[name], version)
	}
}

func newDetectedTech(fingerprints []*templates.Template) *detectedTech {
	originScoped := make(map[string]struct{})
	versionOnly := make(map[string]struct{})
	for _, template := range fingerprints {
		if template.IsOriginScoped() {
			originScoped[template.ID] = struct{}{}
		}
		if extractsOnlyVersion(template) {
			versionOnly[template.ID] = struct{}{}
		}
	}
	return &detectedTech{
		originScoped: originScoped,
		versionOnly:  versionOnly,
		byTarget:     make(map[detectedKey]*techFacts),
		byOrigin:     make(map[detectedKey]*techFacts),
	}
}

func targetKey(input *contextargs.MetaInput) detectedKey {
	return detectedKey{input: input.Input, ip: input.CustomIP}
}

func originKey(input *contextargs.MetaInput) detectedKey {
	return detectedKey{input: normalize.Origin(input.Input), ip: input.CustomIP}
}

func (d *detectedTech) add(input *contextargs.MetaInput, results []*output.ResultEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, result := range results {
		if !result.MatcherStatus {
			continue
		}
		tech := []string{strings.TrimSuffix(result.TemplateID, "-detect")}
		if result.MatcherName != "" {
			tech = append(tech, result.MatcherName)
		}
		if product, ok := result.Info.Metadata["product"].(string); ok && product != "" {
			tech = append(tech, product)
		}
		byKey, key := d.byTarget, targetKey(input)
		if _, ok := d.originScoped[result.TemplateID]; ok {
			byKey, key = d.byOrigin, originKey(input)
		}
		facts := byKey[key]
		if facts == nil {
			facts = &techFacts{}
			byKey[key] = facts
		}
		facts.names = append(facts.names, tech...)
		for _, version := range d.detectedVersions(result) {
			for _, name := range tech {
				facts.addVersion(name, version)
			}
		}
	}
}

// detectedVersions are the distinct versions a result reports. Several are
// all kept, so the target profile drops that version as unknown rather than
// trusting a single one another result reports. Only a version extractor counts, named as the tech
// templates name them: version, detected_version, or version_ and a suffix
// (version_by_generator). A result of a named matcher carries no extractor
// name and every extractor's values mixed, so it counts only when the
// template's one visible extractor is a version extractor, as in the
// WordPress plugin templates, whose outdated_version matcher fires exactly
// on the targets a version matters for.
func (d *detectedTech) detectedVersions(result *output.ResultEvent) []string {
	_, versionOnly := d.versionOnly[result.TemplateID]
	if !isVersionExtractor(result.ExtractorName) && (result.ExtractorName != "" || !versionOnly) {
		return nil
	}
	var versions []string
	for _, value := range result.ExtractedResults {
		if value = strings.TrimSpace(value); value != "" && !slices.Contains(versions, value) {
			versions = append(versions, value)
		}
	}
	return versions
}

func isVersionExtractor(name string) bool {
	return name == "version" || name == "detected_version" || strings.HasPrefix(name, "version_")
}

// extractsOnlyVersion reports whether the one extractor whose values reach
// results is a version extractor; internal extractors only feed matchers.
func extractsOnlyVersion(template *templates.Template) bool {
	lister, ok := template.Executer.(interface{ ProtocolRequests() []protocols.Request })
	if !ok {
		return false
	}
	var visible []string
	for _, request := range lister.ProtocolRequests() {
		for _, compiled := range request.GetCompiledOperators() {
			if compiled == nil {
				continue
			}
			for _, extractor := range compiled.Extractors {
				if !extractor.Internal {
					visible = append(visible, extractor.Name)
				}
			}
		}
	}
	return len(visible) == 1 && isVersionExtractor(visible[0])
}

// of returns what was detected on input and on its origin: the names, and the
// versions detected for some of them.
func (d *detectedTech) of(input *contextargs.MetaInput) ([]string, map[string][]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	merged := &techFacts{}
	for _, facts := range []*techFacts{d.byTarget[targetKey(input)], d.byOrigin[originKey(input)]} {
		if facts == nil {
			continue
		}
		merged.names = append(merged.names, facts.names...)
		for name, versions := range facts.versions {
			for _, version := range versions {
				merged.addVersion(name, version)
			}
		}
	}
	slices.Sort(merged.names)
	return slices.Compact(merged.names), merged.versions
}

// sharedRunProgress is started by the first run with the templates of all
// runs; later runs add their requests to its total instead of starting over.
type sharedRunProgress struct {
	progress.Progress
	templates int
	started   bool
}

func (p *sharedRunProgress) Init(hostCount int64, rulesCount int, requestCount int64) {
	if p.started {
		p.AddToTotal(requestCount)
		return
	}
	p.started = true
	p.Progress.Init(hostCount, p.templates, requestCount)
}

func (p *sharedRunProgress) AddToTaskTotal(delta int64) {
	if tracker, ok := p.Progress.(progress.TaskTracker); ok {
		tracker.AddToTaskTotal(delta)
	}
}

func (p *sharedRunProgress) IncrementTasksBy(count int64) {
	if tracker, ok := p.Progress.(progress.TaskTracker); ok {
		tracker.IncrementTasksBy(count)
	}
}

func (p *sharedRunProgress) IncrementSkippedUnresolved(count int64) {
	if counter, ok := p.Progress.(progress.UnresolvedCounter); ok {
		counter.IncrementSkippedUnresolved(count)
	}
}

func (p *sharedRunProgress) SkippedUnresolved() uint64 {
	if counter, ok := p.Progress.(progress.UnresolvedCounter); ok {
		return counter.SkippedUnresolved()
	}
	return 0
}
