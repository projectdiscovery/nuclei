package templates

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
	stringsutil "github.com/projectdiscovery/utils/strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// Capability identifies an opt-in capability a template may require.
type Capability string

const (
	// CapabilityHeadless requires the -headless flag.
	CapabilityHeadless Capability = "headless"
	// CapabilityCode requires the -code flag.
	CapabilityCode Capability = "code"
	// CapabilityDAST requires the -dast flag.
	CapabilityDAST Capability = "dast"
	// CapabilitySelfContained requires the -enable-self-contained flag.
	CapabilitySelfContained Capability = "self-contained"
	// CapabilityGlobalMatchers requires the -enable-global-matchers flag.
	CapabilityGlobalMatchers Capability = "global-matchers"
	// CapabilityFile requires the -file flag.
	CapabilityFile Capability = "file"
	// CapabilityInteractsh requires interactsh, which -no-interactsh turns off.
	CapabilityInteractsh Capability = "interactsh"
	// CapabilityLLM requires the -llm flag.
	CapabilityLLM Capability = "llm"
)

type capabilityDefinition struct {
	capability   Capability
	stat         string
	flag         string
	templateKind string
	// message overrides MissingFlagMessage for a capability whose flag is not
	// the one that turns it on, such as -no-interactsh.
	message      func(templatePath string) string
	loadBlocking bool
	enabled      func(*types.Options) bool
	required     func(*Template, *types.Options) bool
}

var capabilityDefinitions = []capabilityDefinition{
	{
		capability:   CapabilityHeadless,
		stat:         ExcludedHeadlessTemplateStats,
		flag:         "-headless",
		templateKind: "headless",
		loadBlocking: true,
		enabled: func(options *types.Options) bool {
			return options.Headless
		},
		required: func(template *Template, _ *types.Options) bool {
			return template.HasHeadlessRequest()
		},
	},
	{
		capability:   CapabilityCode,
		stat:         ExcludedCodeTemplateStats,
		flag:         "-code",
		templateKind: "code protocol",
		loadBlocking: true,
		enabled: func(options *types.Options) bool {
			return options.EnableCodeTemplates
		},
		required: func(template *Template, _ *types.Options) bool {
			return template.HasCodeRequest()
		},
	},
	{
		capability:   CapabilityDAST,
		stat:         ExcludedDASTTemplateStats,
		flag:         "-dast",
		templateKind: "DAST",
		loadBlocking: true,
		enabled: func(options *types.Options) bool {
			return options.DAST
		},
		required: func(template *Template, _ *types.Options) bool {
			return template.IsFuzzableRequest()
		},
	},
	{
		capability:   CapabilitySelfContained,
		stat:         ExcludedSelfContainedTemplateStats,
		flag:         "-enable-self-contained",
		templateKind: "self-contained",
		loadBlocking: true,
		enabled: func(options *types.Options) bool {
			return options.EnableSelfContainedTemplates
		},
		required: func(template *Template, _ *types.Options) bool {
			return template.requiresSelfContained()
		},
	},
	{
		capability:   CapabilityGlobalMatchers,
		stat:         ExcludedGlobalMatchersTemplateStats,
		flag:         "-enable-global-matchers",
		templateKind: "global matchers",
		loadBlocking: false,
		enabled: func(options *types.Options) bool {
			return options.EnableGlobalMatchersTemplates
		},
		required: func(template *Template, _ *types.Options) bool {
			return template.requiresGlobalMatchers()
		},
	},
	{
		capability:   CapabilityInteractsh,
		stat:         ExcludedInteractshTemplateStats,
		flag:         "-no-interactsh",
		templateKind: "interactsh",
		message: func(templatePath string) string {
			return fmt.Sprintf("interactsh is turned off, so the interactsh template %q cannot run (remove -no-interactsh to run it).", templatePath)
		},
		loadBlocking: true,
		enabled: func(options *types.Options) bool {
			return !options.NoInteractsh
		},
		required: func(template *Template, options *types.Options) bool {
			return template.requiresInteractsh(options)
		},
	},
	{
		capability:   CapabilityLLM,
		stat:         ExcludedLLMTemplateStats,
		flag:         "-llm",
		templateKind: "llm",
		loadBlocking: true,
		enabled: func(options *types.Options) bool {
			return options.EnableLLM
		},
		required: func(template *Template, _ *types.Options) bool {
			return template.requiresLLM()
		},
	},
	{
		capability:   CapabilityFile,
		stat:         ExcludedFileTemplateStats,
		flag:         "-file",
		templateKind: "file",
		loadBlocking: true,
		enabled: func(options *types.Options) bool {
			return options.EnableFileTemplates
		},
		required: func(template *Template, _ *types.Options) bool {
			return template.HasFileRequest()
		},
	},
}

// AllCapabilities returns all template execution capabilities in evaluation order.
func AllCapabilities() []Capability {
	capabilities := make([]Capability, 0, len(capabilityDefinitions))
	for _, definition := range capabilityDefinitions {
		capabilities = append(capabilities, definition.capability)
	}

	return capabilities
}

// Stat returns the stats key for a missing capability.
func (capability Capability) Stat() string {
	definition, _ := capability.definition()

	return definition.stat
}

// Flag returns the CLI flag enabling the capability.
func (capability Capability) Flag() string {
	definition, _ := capability.definition()

	return definition.flag
}

// TemplateKind returns the template kind label used in missing-flag messages.
func (capability Capability) TemplateKind() string {
	definition, found := capability.definition()
	if !found {
		return string(capability)
	}

	return definition.templateKind
}

func (capability Capability) definition() (capabilityDefinition, bool) {
	for _, definition := range capabilityDefinitions {
		if definition.capability == capability {
			return definition, true
		}
	}

	return capabilityDefinition{}, false
}

// MissingFlagMessage returns a per-template message for a missing capability.
func (capability Capability) MissingFlagMessage(templatePath string) string {
	if definition, found := capability.definition(); found && definition.message != nil {
		return definition.message(templatePath)
	}

	return fmt.Sprintf("%s flag is required for %s template %q.", capability.Flag(), capability.TemplateKind(), templatePath)
}

// CapabilitySet represents enabled template execution capabilities.
type CapabilitySet map[Capability]bool

// CapabilitiesFromOptions returns the template capabilities enabled by options.
func CapabilitiesFromOptions(options *types.Options) CapabilitySet {
	capabilities := make(CapabilitySet, len(capabilityDefinitions))
	for _, definition := range capabilityDefinitions {
		capabilities[definition.capability] = definition.enabled(options)
	}

	return capabilities
}

// Has returns true when a capability is enabled.
func (caps CapabilitySet) Has(capability Capability) bool {
	return caps[capability]
}

// RequiredCapabilities returns the opt-in capabilities required by the template.
func (template *Template) RequiredCapabilities() []Capability {
	var required []Capability

	for _, definition := range capabilityDefinitions {
		if definition.required(template, nil) {
			required = append(required, definition.capability)
		}
	}

	return required
}

func (template *Template) requiresSelfContained() bool {
	if template.SelfContained {
		return true
	}

	for _, request := range template.RequestsHTTP {
		if request != nil && request.SelfContained {
			return true
		}
	}
	for _, request := range template.RequestsNetwork {
		if request != nil && request.SelfContained {
			return true
		}
	}
	for _, request := range template.RequestsHeadless {
		if request != nil && request.SelfContained {
			return true
		}
	}

	return false
}

func (template *Template) requiresGlobalMatchers() bool {
	for _, request := range template.RequestsHTTP {
		if request != nil && request.GlobalMatchers {
			return true
		}
	}

	return false
}

// requiresInteractsh reports whether the template needs an interactsh client:
// one of its requests asks for an interaction URL, or a matcher or extractor
// reads one. Either way it cannot run with -no-interactsh, where every request
// of it fails before it leaves and the scan reports no results over a template
// that never ran.
//
// The check covers every place a request can carry the marker: raw and path for
// http, the body, header values and payload values of a structured request, the
// data of a network input, and the arguments of a javascript request. The
// @tls-sni annotation asks for the same URL without braces, and a DSL that names
// interactsh_protocol or another interaction part reads one, so both count as a
// dependency. A DSL string that merely contains the word, such as
// contains(body, 'interactsh'), does not: it reads the response, not a client.
func (template *Template) requiresInteractsh(options *types.Options) bool {
	var variableAsksForURL bool
	template.Variables.ForEach(func(name string, value interface{}) {
		// a -var on the command line replaces the template's own value, so the
		// marker it carries never reaches the request
		if overriddenByVars(name, options) {
			return
		}
		if text, ok := value.(string); ok && interactshMarkers(text) {
			variableAsksForURL = true
		}
	})
	if variableAsksForURL {
		return true
	}

	for _, request := range template.RequestsHTTP {
		if request == nil {
			continue
		}
		for _, raw := range request.Raw {
			// the annotation is read from the raw request only: it is a preamble
			// line, and the same text in a body asks for nothing
			if interactshMarkers(raw) || interactshSNIAnnotation.MatchString(requestPreamble(raw)) {
				return true
			}
		}
		for _, path := range request.Path {
			if interactshMarkers(path) {
				return true
			}
		}
		if interactshMarkers(request.Body) {
			return true
		}
		for _, value := range request.Headers {
			if interactshMarkers(value) {
				return true
			}
		}
		for _, payload := range request.Payloads {
			if interactshPayload(payload) {
				return true
			}
		}
		if fuzzingCarriesInteractsh(request.Fuzzing) {
			return true
		}
		if operatorsReadInteractsh(request.Matchers, request.Extractors) {
			return true
		}
	}

	for _, request := range template.RequestsNetwork {
		if request == nil {
			continue
		}
		for _, input := range request.Inputs {
			if input != nil && interactshMarkers(input.Data) {
				return true
			}
		}
		for _, payload := range request.Payloads {
			if interactshPayload(payload) {
				return true
			}
		}
		if operatorsReadInteractsh(request.Matchers, request.Extractors) {
			return true
		}
	}

	for _, request := range template.RequestsHeadless {
		if request == nil {
			continue
		}
		for _, step := range request.Steps {
			if step == nil {
				continue
			}
			for _, argument := range step.Data {
				if interactshMarkers(argument) {
					return true
				}
			}
		}
		for _, payload := range request.Payloads {
			if interactshPayload(payload) {
				return true
			}
		}
		if fuzzingCarriesInteractsh(request.Fuzzing) {
			return true
		}
		if operatorsReadInteractsh(request.Matchers, request.Extractors) {
			return true
		}
	}

	for _, request := range template.RequestsJavascript {
		if request == nil {
			continue
		}
		for _, payload := range request.Payloads {
			if interactshPayload(payload) {
				return true
			}
		}
		for _, argument := range request.Args {
			// the runtime renders an argument only when it carries a brace, so an
			// encoded marker is used as written and asks for nothing
			if text, ok := argument.(string); ok && strings.Contains(text, "{") && interactshMarkers(text) {
				return true
			}
		}
		if operatorsReadInteractsh(request.Matchers, request.Extractors) {
			return true
		}
	}

	return false
}

// overriddenByVars reports whether a -var on the command line replaces the
// template variable with this name.
func overriddenByVars(name string, options *types.Options) bool {
	if options == nil || options.Vars.IsEmpty() {
		return false
	}
	_, ok := options.Vars.AsMap()[name]

	return ok
}

// fuzzingCarriesInteractsh reports whether a fuzzing rule substitutes a value
// that asks for an interaction URL.
func fuzzingCarriesInteractsh(rules []*fuzz.Rule) bool {
	for _, rule := range rules {
		if rule == nil {
			continue
		}
		for _, value := range rule.Fuzz.Value {
			if interactshMarkers(value) {
				return true
			}
		}
		if rule.Fuzz.KV == nil {
			continue
		}
		var marked bool
		rule.Fuzz.KV.Iterate(func(_ string, value string) bool {
			marked = interactshMarkers(value)
			return !marked
		})
		if marked {
			return true
		}
	}

	return false
}

// interactshPayload reports whether a payload value asks for an interaction URL.
// A payload is a list of values or a single value, and both are rendered.
func interactshPayload(payload interface{}) bool {
	switch typed := payload.(type) {
	case string:
		return interactshMarkers(typed)
	case []string:
		for _, value := range typed {
			if interactshMarkers(value) {
				return true
			}
		}
	case []interface{}:
		for _, value := range typed {
			if text, ok := value.(string); ok && interactshMarkers(text) {
				return true
			}
		}
	}

	return false
}

// interactshSNIAnnotation matches the raw-request annotation that asks for an
// interaction URL as the TLS server name, the same contract the runtime reads.
var interactshSNIAnnotation = regexp.MustCompile(`(?m)^[\t ]*@tls-sni:[\t ]*(?:https?://)?interactsh-url[\t ]*\r?$`)

// requestLineEnd finds where a raw request stops being annotations and starts
// being the request itself.
var requestLineEnd = regexp.MustCompile(`(?m)^[A-Za-z]+ [^\r\n]+ HTTP/\d`)

// requestPreamble returns the part of a raw request before its request line.
// The runtime reads annotations only there: the same line in a body is body
// text, not a directive.
func requestPreamble(raw string) string {
	if index := requestLineEnd.FindStringIndex(raw); index != nil {
		return raw[:index[0]]
	}

	return ""
}

// interactshMarkers reports whether text asks for an interaction URL. The SNI
// annotation is checked separately and only on a raw request: it is a preamble
// line, while the same words in a body are just body text.
func interactshMarkers(text string) bool {
	return marker.HasInteractshURLMarker(text)
}

// interactshPartNames are the event parts that carry interaction data.
var interactshPartNames = []string{"interactsh_protocol", "interactsh_ip", "interactsh_request", "interactsh_response"}

// operatorsReadInteractsh reports whether a matcher or extractor reads
// interaction data, by part or by naming a part in its DSL.
func operatorsReadInteractsh(matchersList []*matchers.Matcher, extractorsList []*extractors.Extractor) bool {
	for _, matcher := range matchersList {
		if matcher == nil {
			continue
		}
		if stringsutil.HasPrefixI(matcher.Part, "interactsh") {
			return true
		}
		if namesInteractshPart(matcher.DSL) {
			return true
		}
	}
	for _, extractor := range extractorsList {
		if extractor == nil {
			continue
		}
		if stringsutil.HasPrefixI(extractor.Part, "interactsh") {
			return true
		}
		if namesInteractshPart(extractor.DSL) {
			return true
		}
	}

	return false
}

// namesInteractshPart reports whether a DSL expression reads one of the parts
// that carry interaction data. Quoted text is dropped first: a string literal
// that happens to spell a part name is data to compare against, not a read of
// the part itself, so contains(body, 'interactsh_protocol') reads the body.
func namesInteractshPart(dsl []string) bool {
	for _, expression := range dsl {
		unquoted := stripQuotedLiterals(expression)
		for _, part := range interactshPartNames {
			if stringsutil.ContainsAnyI(unquoted, part) {
				return true
			}
		}
	}

	return false
}

// stripQuotedLiterals removes single and double quoted text from an expression.
func stripQuotedLiterals(expression string) string {
	var builder strings.Builder
	var quote rune
	for _, char := range expression {
		switch {
		case quote != 0:
			if char == quote {
				quote = 0
			}
		case char == '\'' || char == '"':
			quote = char
		default:
			builder.WriteRune(char)
		}
	}

	return builder.String()
}

// requiresLLM reports whether any http matcher in the template is an llm
// matcher, so the capability check can exclude it when -llm is off rather than
// letting it silently fail closed to no match at scan time.
func (template *Template) requiresLLM() bool {
	for _, request := range template.RequestsHTTP {
		if request == nil {
			continue
		}
		for _, matcher := range request.Matchers {
			if matcher != nil && matcher.GetType() == matchers.LLMMatcher {
				return true
			}
		}
		for _, extractor := range request.Extractors {
			if extractor != nil && extractor.GetType() == extractors.LLMExtractor {
				return true
			}
		}
	}

	return false
}

// MissingCapabilities returns all disabled capabilities required by the template.
func (template *Template) MissingCapabilities(caps CapabilitySet) []Capability {
	return template.missingCapabilities(caps, false, nil)
}

// MissingLoadCapabilities returns disabled capabilities that prevent a template
// from being loaded into the execution store.
func (template *Template) MissingLoadCapabilities(caps CapabilitySet) []Capability {
	return template.missingCapabilities(caps, true, nil)
}

// MissingLoadCapabilitiesFor is MissingLoadCapabilities with the scan's options,
// for a capability whose requirement depends on them, such as a template
// variable a -var on the command line overrides.
func (template *Template) MissingLoadCapabilitiesFor(caps CapabilitySet, options *types.Options) []Capability {
	return template.missingCapabilities(caps, true, options)
}

func (template *Template) missingCapabilities(caps CapabilitySet, loadOnly bool, options *types.Options) []Capability {
	var missing []Capability

	for _, definition := range capabilityDefinitions {
		if loadOnly && !definition.loadBlocking {
			continue
		}
		if definition.required(template, options) && !caps.Has(definition.capability) {
			missing = append(missing, definition.capability)
		}
	}

	return missing
}
