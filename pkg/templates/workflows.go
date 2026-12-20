package templates

import (
	"path/filepath"
	"strings"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

// compileWorkflow compiles the workflow for execution
func compileWorkflow(path string, preprocessor Preprocessor, options *protocols.ExecutorOptions, workflow *workflows.Workflow, loader model.WorkflowLoader) {
	for _, workflow := range workflow.Workflows {
		if err := parseWorkflow(path, preprocessor, workflow, options, loader); err != nil {
			gologger.Warning().Msgf("Could not parse workflow %s: %v\n", path, err)
			continue
		}
	}
}

// parseWorkflow parses and compiles all templates of the workflow at path
// recursively.
func parseWorkflow(path string, preprocessor Preprocessor, workflow *workflows.WorkflowTemplate, options *protocols.ExecutorOptions, loader model.WorkflowLoader) error {
	if workflow.Template == "" && workflow.Tags.IsEmpty() {
		return errors.New("invalid workflow with no templates or tags")
	}

	// subtemplates are parsed first: a template that does not pass the
	// filters is loaded only when one of its subtemplates was loaded, as
	// subtemplates run only after it
	shouldNotValidate := false
	for _, subtemplates := range workflow.Subtemplates {
		if err := parseWorkflow(path, preprocessor, subtemplates, options, loader); err != nil {
			gologger.Warning().Msgf("Could not parse workflow: %v\n", err)
			continue
		}
		shouldNotValidate = shouldNotValidate || len(subtemplates.Executers) > 0
	}
	var matcherErr error
	for _, matcher := range workflow.Matchers {
		if len(matcher.Name.ToSlice()) > 0 {
			if err := matcher.Compile(); err != nil {
				matcherErr = errors.Wrap(err, "could not compile workflow matcher")
				break
			}
		}
		for _, subtemplates := range matcher.Subtemplates {
			if err := parseWorkflow(path, preprocessor, subtemplates, options, loader); err != nil {
				gologger.Warning().Msgf("Could not parse workflow: %v\n", err)
				continue
			}
			shouldNotValidate = shouldNotValidate || len(subtemplates.Executers) > 0
		}
	}
	if err := parseWorkflowTemplate(path, workflow, preprocessor, options, loader, shouldNotValidate); err != nil {
		return err
	}
	// warnings show only with -v, so the count is shown after loading
	if shouldNotValidate && len(workflow.Executers) == 0 {
		stats.Increment(SkippedWorkflowStepStats)
		gologger.Warning().Msgf("Workflow %s: step %s loaded no templates, so its subtemplates will not run",
			path, describeWorkflowStep(workflow))
	}
	return matcherErr
}

// stepPathFromWorkflow returns the path of a step's template resolved against
// the directory of the workflow that names it. An absolute path, a template
// URL, a remote workflow and a workflow loaded from a reader are returned
// unchanged: a URL is fetched by the parser, and joining it onto a directory
// would name a local file that does not exist.
func stepPathFromWorkflow(workflowPath, stepPath string) string {
	if stepPath == "" || workflowPath == "" || filepath.IsAbs(stepPath) {
		return stepPath
	}
	if isTemplateURL(stepPath) || isTemplateURL(workflowPath) {
		return stepPath
	}
	return filepath.Join(filepath.Dir(workflowPath), stepPath)
}

// isTemplateURL reports whether a workflow or a step names its template by URL.
func isTemplateURL(path string) bool {
	return strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://")
}

// catalogFindsTemplate reports whether the catalog resolves a template path to
// at least one file. The scan filters are not applied here: a template they drop
// still counts as found.
func catalogFindsTemplate(cat catalog.Catalog, templatePath string) bool {
	matches, err := cat.GetTemplatePath(templatePath)
	return err == nil && len(matches) > 0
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
		stepPath := workflow.Template
		if options.Catalog == nil || !catalogFindsTemplate(options.Catalog, stepPath) {
			stepPath = stepPathFromWorkflow(workflowPath, stepPath)
		}
		paths = loader.GetTemplatePaths([]string{stepPath}, noValidate)
	}
	if len(paths) == 0 {
		return nil
	}

	var workflowTemplates []*Template

	caps := CapabilitiesFromOptions(options.Options)
	for _, path := range paths {
		template, err := Parse(path, preprocessor, options.Copy())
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

		if template.HasCodeRequest() && !template.Verified {
			// unverified code templates are not allowed in workflows
			stats.Increment(SkippedUnverifiedCodeTemplateStats)
			gologger.Warning().Msgf("Skipping unverified code template(s) from workflow: %v\n", path)
			continue
		}

		if template.IsUnsignedJavascriptTemplate() {
			// unverified javascript templates are not allowed in workflows
			stats.Increment(SkippedUnverifiedJavascriptTemplateStats)
			gologger.Warning().Msgf("Skipping unverified javascript template(s) from workflow: %v\n", path)
			continue
		}

		if missingCaps := template.MissingLoadCapabilities(caps); len(missingCaps) > 0 {
			for _, capability := range missingCaps {
				stats.Increment(capability.Stat())
				gologger.Warning().Msgf("Skipping workflow subtemplate: %s", capability.MissingFlagMessage(path))
			}
			continue
		}

		if template.UsesRequestSignature() && !template.Verified {
			stats.Increment(SkippedRequestSignatureTemplateStats)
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
