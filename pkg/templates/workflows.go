package templates

import (
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	yamlutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

// compileWorkflow compiles the workflow for execution, dropping empty steps.
func compileWorkflow(path string, preprocessor Preprocessor, options *protocols.ExecutorOptions, workflow *workflows.Workflow, loader model.WorkflowLoader) {
	kept := workflow.Workflows[:0]
	for _, step := range workflow.Workflows {
		if err := parseWorkflow(path, preprocessor, step, options, loader); err != nil {
			gologger.Warning().Msgf("Could not parse workflow %s: %v\n", path, err)
			continue
		}
		if step != nil {
			kept = append(kept, step)
		}
	}
	workflow.Workflows = kept
}

// parseWorkflow parses and compiles all templates of the workflow at path
// recursively.
func parseWorkflow(path string, preprocessor Preprocessor, workflow *workflows.WorkflowTemplate, options *protocols.ExecutorOptions, loader model.WorkflowLoader) error {
	// A workflow file can carry an empty step or an empty subtemplate, which
	// the scan cannot run. Report it rather than dereferencing it.
	if workflow == nil {
		return errors.New("invalid empty workflow step")
	}

	if workflow.Template == "" && workflow.Tags.IsEmpty() {
		return errors.New("invalid workflow with no templates or tags")
	}

	// subtemplates are parsed first: a template that does not pass the
	// filters is loaded only when one of its subtemplates was loaded, as
	// subtemplates run only after it
	shouldNotValidate := false
	keptSubs := workflow.Subtemplates[:0]
	for _, subtemplate := range workflow.Subtemplates {
		if err := parseWorkflow(path, preprocessor, subtemplate, options, loader); err != nil {
			gologger.Warning().Msgf("Could not parse workflow: %v\n", err)
			continue
		}
		keptSubs = append(keptSubs, subtemplate)
		shouldNotValidate = shouldNotValidate || len(subtemplate.Executers) > 0
	}
	workflow.Subtemplates = keptSubs

	if len(workflow.Matchers) > 0 {
		workflow.ConfiguredMatchers = true
	}
	keptMatchers := workflow.Matchers[:0]
	for _, matcher := range workflow.Matchers {
		if matcher == nil {
			gologger.Warning().Msgf("Could not parse workflow %s: invalid empty workflow matcher\n", path)
			continue
		}
		if len(matcher.Name.ToSlice()) > 0 {
			if err := matcher.Compile(); err != nil {
				gologger.Warning().Msgf("Could not parse workflow %s: could not compile workflow matcher: %v\n", path, err)
				continue
			}
		}
		keptMatcherSubs := matcher.Subtemplates[:0]
		for _, subtemplate := range matcher.Subtemplates {
			if err := parseWorkflow(path, preprocessor, subtemplate, options, loader); err != nil {
				gologger.Warning().Msgf("Could not parse workflow: %v\n", err)
				continue
			}
			keptMatcherSubs = append(keptMatcherSubs, subtemplate)
			shouldNotValidate = shouldNotValidate || len(subtemplate.Executers) > 0
		}
		matcher.Subtemplates = keptMatcherSubs
		keptMatchers = append(keptMatchers, matcher)
	}
	workflow.Matchers = keptMatchers

	if err := parseWorkflowTemplate(path, workflow, preprocessor, options, loader, shouldNotValidate); err != nil {
		return err
	}
	// warnings show only with -v, so the count is shown after loading
	if shouldNotValidate && len(workflow.Executers) == 0 {
		stats.Increment(SkippedWorkflowStepStats)
		gologger.Warning().Msgf("Workflow %s: step %s loaded no templates, so its subtemplates will not run",
			path, describeWorkflowStep(workflow))
	}
	return nil
}


// stepNamesWorkflowFile reports whether the file a step names declares workflow
// steps. A step runs templates, and the loader never offers a workflow as one,
// so such a step selects nothing; the caller reports that instead of leaving a
// workflow that runs nothing and says nothing.
func stepNamesWorkflowFile(options *protocols.ExecutorOptions, workflowPath, stepPath string) bool {
	if options == nil || options.Catalog == nil {
		return false
	}
	resolved := WorkflowStepPath(options.Catalog, workflowPath, stepPath)
	reader, err := utils.ReaderFromPathOrURL(resolved, options.Catalog)
	if err != nil {
		return false
	}
	defer func() {
		_ = reader.Close()
	}()

	data, err := io.ReadAll(io.LimitReader(reader, maxWorkflowStepProbeBytes))
	if err != nil {
		return false
	}

	var holder struct {
		Workflows []map[string]interface{} `yaml:"workflows"`
	}
	if err := yamlutil.Unmarshal(data, &holder); err != nil {
		return false
	}

	return len(holder.Workflows) > 0
}

// maxWorkflowStepProbeBytes bounds the file the workflow-step probe reads. A
// workflow file is small; a large file is not one, and is not read to find out.
const maxWorkflowStepProbeBytes = 1 << 20

// stepPathFromWorkflow returns the path of a step's template resolved against
// the directory of the workflow that names it. A rooted path, a template URL, a
// remote workflow and a workflow loaded from a reader are returned unchanged: a
// URL is fetched by the parser, and joining a rooted path onto a directory would
// name a file the step did not ask for. A step of a workflow that is itself
// rooted without a volume is returned unchanged too: the catalog reads that
// workflow as written but reads a path joined to it as relative.
func stepPathFromWorkflow(workflowPath, stepPath string) string {
	if stepPath == "" || workflowPath == "" || isRootedPath(stepPath) {
		return stepPath
	}
	if isTemplateURL(stepPath) || isTemplateURL(workflowPath) {
		return stepPath
	}
	if isRootedPath(workflowPath) && !filepath.IsAbs(workflowPath) {
		// On Windows a workflow rooted at the current drive, such as
		// /workflows/a.yaml, carries no volume: the catalog resolves it from
		// the drive root but resolves a path joined to it as relative, from the
		// working directory, which can name a file that is not the workflow's
		// sibling. The step is left as written, as it was before this fallback.
		return stepPath
	}
	if !strings.ContainsRune(workflowPath, '\\') {
		// A workflow named with slashes comes from an FS-backed catalog, which
		// names its files the same way, and the joined path is resolved through
		// it: joining with the OS separator would name a file the catalog does
		// not have on Windows.
		return path.Join(path.Dir(workflowPath), filepath.ToSlash(stepPath))
	}
	return filepath.Join(filepath.Dir(workflowPath), stepPath)
}

// isRootedPath reports whether a step path names a location of its own rather
// than one relative to its workflow. filepath.IsAbs alone does not say: on
// Windows a path rooted at the current drive, such as /opt/leaf.yaml or
// \opt\leaf.yaml, is rooted but carries no volume.
func isRootedPath(stepPath string) bool {
	if filepath.IsAbs(stepPath) || filepath.VolumeName(stepPath) != "" {
		return true
	}
	return strings.HasPrefix(stepPath, "/") || strings.HasPrefix(stepPath, `\`)
}

// isTemplateURL reports whether a workflow or a step names its template by URL.
// The scheme is matched without regard to case, as the catalog does: the parser
// fetches the URL as written.
func isTemplateURL(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// WorkflowStepPath returns the path a step's template is loaded from: the step's
// own path when the catalog finds it, and otherwise the path resolved against
// the workflow file that names it.
func WorkflowStepPath(cat catalog.Catalog, workflowPath, stepPath string) string {
	if cat == nil || !catalogFindsTemplate(cat, stepPath) {
		return stepPathFromWorkflow(workflowPath, stepPath)
	}
	return stepPath
}

// catalogFindsTemplate reports whether the catalog resolves a template path to
// at least one file. The scan filters are not applied here: a template they drop
// still counts as found.
func catalogFindsTemplate(cat catalog.Catalog, templatePath string) bool {
	// A lookup that reads some directories and fails on others still returns the
	// files it could read. Those matches are found; the loader reports the error
	// it got and carries on with them, so requiring a clean error here would drop
	// a step's templates and fall back to the workflow-relative path.
	matches, err := cat.GetTemplatePath(templatePath)
	if len(matches) > 0 {
		return true
	}
	// A path that is there but cannot be read is not a path that is missing: the
	// step keeps it, so the loader reports the error it got, instead of resolving
	// it against the workflow and loading a different selection quietly.
	return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, disk.ErrNoTemplatesFound) && !errors.Is(err, disk.ErrNoSuchPath)
}

// describeWorkflowStep names a workflow step by the templates it selects.
func describeWorkflowStep(workflow *workflows.WorkflowTemplate) string {
	if !workflow.Tags.IsEmpty() {
		return "tags " + workflow.Tags.String()
	}
	return workflow.Template
}

// parseWorkflowTemplate parses a workflow template creating an executer
func parseWorkflowTemplate(workflowPath string, workflow *workflows.WorkflowTemplate, preprocessor Preprocessor, options *protocols.ExecutorOptions, loader model.WorkflowLoader, noValidate bool) error {
	var paths []string

	subTemplateTags := workflow.Tags
	if !subTemplateTags.IsEmpty() {
		paths = loader.GetTemplatePathsByTags(subTemplateTags.ToSlice(), noValidate)
	} else {
		// A step names its template relative to the workflow when neither the
		// working directory nor the templates directory has that path. The
		// catalog is asked first, so a step the filters drop is still found and
		// is never resolved against the workflow, which would load a template
		// the filters excluded or log an error for a path that never existed.
		paths = loader.GetTemplatePaths([]string{WorkflowStepPath(options.Catalog, workflowPath, workflow.Template)}, noValidate)
	}
	if len(paths) == 0 {
		// A step that names a workflow file selects no template: the loader
		// never offers a workflow as a step's template, because a workflow
		// cannot run as one. Saying so is the difference between a scan that
		// reports no results and one that says why it reported none.
		if workflow.Template != "" && workflow.Tags.IsEmpty() && stepNamesWorkflowFile(options, workflowPath, workflow.Template) {
			gologger.Warning().Msgf("Workflow step %q in %s names the workflow %s, and a workflow cannot run as a step, so this step runs nothing\n", workflow.Template, workflowPath, workflow.Template)
		}
		return nil
	}

	var workflowTemplates []*Template
	// A scan drops a subtemplate it may not run. Validation names each one in a
	// warning once the step has been walked, so a workflow whose steps will never
	// execute does not pass silently.
	var skippedSubtemplates []string

	caps := CapabilitiesFromOptions(options.Options)
	var allowedDomains []string
	if options.Options != nil {
		allowedDomains = config.EffectiveRemoteTemplateDomains(options.Options.RemoteTemplateDomainList)
	} else {
		allowedDomains = config.EffectiveRemoteTemplateDomains(nil)
	}
	for _, path := range paths {
		parseOpts := options.Copy()
		if provider, ok := loader.(interface {
			RemoteCatalog() catalog.Catalog
			MatchesRemoteTemplateDomains([]string) bool
		}); ok && provider.MatchesRemoteTemplateDomains(allowedDomains) {
			parseOpts.Catalog = provider.RemoteCatalog()
		} else {
			var snapshots *utils.RemoteTemplateSnapshots
			if parser, ok := parseOpts.Parser.(*Parser); ok && parser != nil && !parseOpts.DoNotCache {
				snapshots = parser.RemoteSnapshots(utils.RemoteTemplatePolicyKey(allowedDomains))
			}
			parseOpts.Catalog = utils.WithRemoteURLValidatorSnapshots(parseOpts.Catalog, func(rawURL string) error {
				return config.ValidateRemoteTemplateURL(rawURL, allowedDomains)
			}, snapshots)
		}
		template, err := Parse(path, preprocessor, parseOpts)
		if err != nil {
			gologger.Warning().Msgf("Could not parse workflow template %s: %v\n", path, err)
			continue
		}

		if template == nil {
			continue
		}

		// A step runs templates, so a step that names another workflow file is
		// parsed as one, finds no request, and leaves the step with nothing to
		// run. Saying so is the difference between a workflow that reports no
		// results and a workflow that says why it reported none.
		if len(template.Workflows) > 0 {
			gologger.Warning().Msgf("Workflow step %q in %s names the workflow %s: a step runs templates, not another workflow, so this step runs nothing\n", workflow.Template, workflowPath, path)
			continue
		}

		if template.Executer == nil {
			gologger.Warning().Msgf("Could not parse workflow template %s: no executer found\n", path)
			continue
		}

		if options.Options.DisableUnsignedTemplates && !template.Verified {
			// skip unverified templates when prompted to do so
			stats.Increment(SkippedUnverifiedTemplateStats)
			continue
		}

		// The scan's own unsigned gates decide which templates a workflow may run,
		// so a gate that changes there changes here too.
		if reason := template.UnsignedSkipReason(); reason == UnsignedSkipCode || reason == UnsignedSkipJavascript {
			if reason == UnsignedSkipCode {
				stats.Increment(SkippedUnverifiedCodeTemplateStats)
			} else {
				stats.Increment(SkippedUnverifiedJavascriptTemplateStats)
			}
			gologger.Warning().Msgf("Skipping unverified %s template(s) from workflow: %v\n", reason, path)
			skippedSubtemplates = append(skippedSubtemplates, fmt.Sprintf("%s: unsigned %s template", path, reason))
			continue
		}

		if missingCaps := template.MissingLoadCapabilities(caps); len(missingCaps) > 0 {
			for _, capability := range missingCaps {
				stats.Increment(capability.Stat())
				gologger.Warning().Msgf("Skipping workflow subtemplate: %s", capability.MissingFlagMessage(path))
			}
			continue
		}

		if template.UnsignedSkipReason() == UnsignedSkipRequestSignature {
			stats.Increment(SkippedRequestSignatureTemplateStats)
			skippedSubtemplates = append(skippedSubtemplates, fmt.Sprintf("%s: unsigned template that signs its requests", path))
			continue
		}

		// increment signed/unsigned counters. RecordSignature creates the
		// counter for verifiers registered at runtime, which SignatureStats
		// does not preallocate.
		if template.Verified {
			verifier := template.TemplateVerifier
			if verifier == "" {
				verifier = keys.PDVerifier
			}
			RecordSignature(verifier)
		} else {
			RecordSignature(Unsigned)
		}
		workflowTemplates = append(workflowTemplates, template)
	}

	// A scan drops a step it may not run and carries on, so validation reports the
	// same step the same way: a warning that names what will not run. The exit
	// status stays with the structural errors, which is what -validate does for a
	// template the scan skips when it is named directly.
	if options.Options.Validate && len(skippedSubtemplates) > 0 {
		message := fmt.Sprintf("Workflow step %s selects templates a scan would skip: %s", describeWorkflowStep(workflow), strings.Join(skippedSubtemplates, "; "))
		if options.Logger != nil {
			options.Logger.Warning().Msgf("%s\n", message)
		} else {
			gologger.Warning().Msgf("%s\n", message)
		}
	}

	finalTemplates, _, _ := ClusterTemplates(workflowTemplates, options.Copy())
	for _, template := range finalTemplates {
		workflow.Executers = append(workflow.Executers, &workflows.ProtocolExecuterPair{
			Executer:     template.Executer,
			Options:      options,
			TemplateType: template.Type(),
		})
	}

	return nil
}
