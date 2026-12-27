package templates

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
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
		paths = loader.GetTemplatePaths([]string{workflow.Template}, noValidate)
		if len(paths) == 0 && workflowPath != "" && !filepath.IsAbs(workflow.Template) && !utils.IsURL(workflowPath) && !utils.IsURL(workflow.Template) {
			if candidate := filepath.Join(filepath.Dir(workflowPath), workflow.Template); candidate != workflow.Template {
				paths = loader.GetTemplatePaths([]string{candidate}, noValidate)
			}
		}
	}
	if len(paths) == 0 {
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
