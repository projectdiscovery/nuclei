package automaticscan

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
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
	return &Service{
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
	}, nil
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

	if len(finalTags) == 0 {
		gologger.Warning().Msgf("Skipping automatic scan since no tags were found on %v\n", input.Input)
		return
	}
	if s.opts.Options.VerboseVerbose {
		gologger.Print().Msgf("Final tags identified for %v: %+v\n", input.Input, finalTags)
	}

	finalTemplates, err := LoadTemplatesWithTags(s.ServiceOpts, s.templateDirs, finalTags, false)
	if err != nil {
		gologger.Error().Msgf("%v Error loading templates: %s\n", input.Input, err)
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

type sharedProgress struct {
	progress.Progress
}

func (p *sharedProgress) Init(hostCount int64, rulesCount int, requestCount int64) {}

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

// normalizeTagName lowercases a matcher name or tag the way template tags are
// stored when a template is compiled: the loader compares tags exactly, so a
// matcher named "WordPress" would otherwise select nothing.
func normalizeTagName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// roleTags name a template's role or protocol rather than the product it
// detects. They say nothing about the target, so they never select templates.
var roleTags = map[string]struct{}{
	"tech": {}, "waf": {}, "favicon": {}, "detect": {},
	// a CVE id names the bug a template looks for, not the product: a template
	// called CVE-2026-28318 carries cve without the target being "cve"
	"cve": {},
}

// protocolAliases are the other names a template's protocol carries in its tags,
// keyed by the name Type().String() reports. A network template is tagged
// "network" and a javascript one "js", so the canonical name alone leaves the
// alias to pass the whole-word test.
var protocolAliases = map[string][]string{
	"tcp":        {"network"},
	"javascript": {"js"},
}

// isProtocolTag reports whether a tag names the protocol the template runs over
// rather than the product it found.
func isProtocolTag(tag, protocol string) bool {
	if protocol != "" && tag == protocol {
		return true
	}
	for _, alias := range protocolAliases[protocol] {
		if tag == alias {
			return true
		}
	}
	return false
}

// extractedWithoutMatchers reports whether the result comes from operators that
// have extractors only and extracted something: Execute sets Matched from the
// matchers alone, so such a detection reports Matched false although it hit.
func extractedWithoutMatchers(result *operators.Result) bool {
	return result.Extracted && result.Operators != nil && len(result.Operators.Matchers) == 0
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
	// before the condition failed, and a result is generated for each of them
	// even though the detection did not succeed. Those names belong to the
	// operator result itself; a name outside them comes from an earlier block
	// that did match, which a later block's failure does not take back.
	failedNames := make(map[string]struct{})
	if !event.OperatorsResult.Matched {
		for name := range event.OperatorsResult.Matches {
			failedNames[normalizeTagName(name)] = struct{}{}
		}
	} else {
		for name := range event.OperatorsResult.Matches {
			if name := normalizeTagName(name); name != "" {
				tags[name] = struct{}{}
			}
		}
	}
	if template == nil {
		return
	}
	protocol := normalizeTagName(template.Type().String())
	for _, result := range event.Results {
		if result == nil {
			continue
		}
		// The operator result holds the names of one block only, and a template
		// that matches in several blocks reports one result per block.
		matcherName := normalizeTagName(result.MatcherName)
		if matcherName == "" && !event.OperatorsResult.Matched && !extractedWithoutMatchers(event.OperatorsResult) {
			// A matcher block that did not match gives no evidence that a result
			// without a matcher name is a hit, and its tags say nothing about the
			// target. A template with extractors and no matchers never sets Matched,
			// so its extracted values are the hit and its result still counts.
			continue
		}
		if _, failed := failedNames[matcherName]; failed {
			// this result is the failed detection's own, not an earlier block's
			continue
		}
		if matcherName != "" {
			tags[matcherName] = struct{}{}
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
		severity := strings.ToLower(result.Info.SeverityHolder.Severity.String())
		for _, tag := range result.Info.Tags.ToSlice() {
			tag = normalizeTagName(tag)
			if _, role := roleTags[tag]; role {
				// a role tag names what the template does, not what it found
				continue
			}
			// the protocol the template runs over and the severity it reports say
			// what the template is, not what it found: "tomcat-http-detect" carries
			// http as a whole word, and keeping it would select every template
			// written over http
			if isProtocolTag(tag, protocol) || tag == severity {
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
