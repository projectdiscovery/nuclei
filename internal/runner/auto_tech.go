package runner

import (
	"context"
	"maps"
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
// leave out only because of the detected version.
func (r *Runner) versionSkips(profiles *targetprofile.Registry, tpls []*templates.Template) (runs, requests int) {
	r.inputProvider.Iterate(func(input *contextargs.MetaInput) bool {
		selection, ok := profiles.For(input).(*targetprofile.Selection)
		if !ok {
			return true
		}
		for _, template := range tpls {
			if selection.SkipsForVersion(template.Path) {
				runs++
				requests += template.TotalRequests
			}
		}
		return true
	})
	return runs, requests
}

// detectedTech collects, per target, the names the tech templates matched:
// matcher names (tech-detect reports products that way), declared products,
// and template ids without -detect. Extra names only select more templates.
// A result of an extractor named "version" also records that version for its
// names.
//
// An origin-scoped template runs once per origin, so what it detects is kept
// for the origin and applies to every target there.
type detectedTech struct {
	originScoped map[string]struct{}
	mu           sync.Mutex
	byTarget     map[detectedKey]*techFacts
	byOrigin     map[detectedKey]*techFacts
}

type detectedKey struct {
	input string
	ip    string
}

// techFacts are the names and versions detected on one target or origin. A
// name detected with two different versions keeps an empty one, so a version
// the tech templates disagree on is treated as unknown.
type techFacts struct {
	names    []string
	versions map[string]string
}

func (f *techFacts) addVersion(name, version string) {
	if f.versions == nil {
		f.versions = make(map[string]string)
	}
	if known, ok := f.versions[name]; ok && known != version {
		version = ""
	}
	f.versions[name] = version
}

func newDetectedTech(fingerprints []*templates.Template) *detectedTech {
	originScoped := make(map[string]struct{})
	for _, template := range fingerprints {
		if template.IsOriginScoped() {
			originScoped[template.ID] = struct{}{}
		}
	}
	return &detectedTech{
		originScoped: originScoped,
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
		if version := detectedVersion(result); version != "" {
			for _, name := range tech {
				facts.addVersion(name, version)
			}
		}
	}
}

// detectedVersion is the version a result reports, or "" when it reports
// none or several. Only a version extractor counts, named as the tech
// templates name them: version, detected_version, or version_ and a suffix
// (version_by_generator). A template with named matchers writes one result
// per matcher with every extractor's values mixed, so its version cannot be
// told apart.
func detectedVersion(result *output.ResultEvent) string {
	if !isVersionExtractor(result.ExtractorName) {
		return ""
	}
	var version string
	for _, value := range result.ExtractedResults {
		value = strings.TrimSpace(value)
		switch {
		case value == "" || value == version:
		case version == "":
			version = value
		default:
			return ""
		}
	}
	return version
}

func isVersionExtractor(name string) bool {
	return name == "version" || name == "detected_version" || strings.HasPrefix(name, "version_")
}

// of returns what was detected on input and on its origin: the names, and the
// versions known for some of them.
func (d *detectedTech) of(input *contextargs.MetaInput) ([]string, map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	merged := &techFacts{}
	for _, facts := range []*techFacts{d.byTarget[targetKey(input)], d.byOrigin[originKey(input)]} {
		if facts == nil {
			continue
		}
		merged.names = append(merged.names, facts.names...)
		for name, version := range facts.versions {
			merged.addVersion(name, version)
		}
	}
	slices.Sort(merged.names)
	maps.DeleteFunc(merged.versions, func(_, version string) bool { return version == "" })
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
