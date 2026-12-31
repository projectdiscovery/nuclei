package extractors

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/antchfx/xpath"
	"github.com/itchyny/gojq"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/cache"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
)

// CompileExtractors performs the initial setup operation on an extractor
func (e *Extractor) CompileExtractors() error {
	// Set up the extractor type
	computedType, err := toExtractorTypes(e.GetType().String())
	if err != nil {
		return fmt.Errorf("unknown extractor type specified: %s", e.Type)
	}
	e.extractorType = computedType

	if e.extractorType == RegexExtractor && e.RegexGroup < 0 {
		return fmt.Errorf("regex extractor group must be >= 0, got %d", e.RegexGroup)
	}

	// group is only read by regex extractors, but published templates set it on
	// json and kval extractors, including CVE-2024-3848. Rejecting it fails
	// template validation, so it stays ignored outside regex.
	// attribute on the wrong type is rejected by validateTypeSpecificFields.

	var requiredField string
	var valueCount int
	switch e.extractorType {
	case RegexExtractor:
		requiredField, valueCount = "regex", len(e.Regex)
	case KValExtractor:
		requiredField, valueCount = "kval", len(e.KVal)
	case JSONExtractor:
		requiredField, valueCount = "json", len(e.JSON)
	case XPathExtractor:
		requiredField, valueCount = "xpath", len(e.XPath)
	case DSLExtractor:
		requiredField, valueCount = "dsl", len(e.DSL)
	case LLMExtractor:
		requiredField, valueCount = "schema", len(e.Schema)
	}
	if valueCount == 0 {
		return fmt.Errorf("%s extractor requires at least one %s value", e.extractorType, requiredField)
	}

	if err := e.validateTypeSpecificFields(); err != nil {
		return err
	}

	// Reset compiled slices so repeated calls to CompileExtractors are idempotent
	// and do not share backing arrays with cached templates.
	e.regexCompiled = nil
	e.jsonCompiled = nil
	e.dslCompiled = nil

	// Compile the regexes
	for _, regex := range e.Regex {
		if cached, err := cache.Regex().GetIFPresent(regex); err == nil && cached != nil {
			if err := validateRegexGroup(e, cached, regex); err != nil {
				return err
			}
			e.regexCompiled = append(e.regexCompiled, cached)
			continue
		}
		compiled, err := regexp.Compile(regex)
		if err != nil {
			return fmt.Errorf("could not compile regex: %s", regex)
		}
		if err := validateRegexGroup(e, compiled, regex); err != nil {
			return err
		}
		_ = cache.Regex().Set(regex, compiled)
		e.regexCompiled = append(e.regexCompiled, compiled)
	}
	for i, kval := range e.KVal {
		e.KVal[i] = strings.ToLower(kval)
	}

	for _, rawQuery := range e.JSON {
		query, err := gojq.Parse(rawQuery)
		if err != nil {
			return fmt.Errorf("could not parse json query %q: %w", rawQuery, err)
		}
		compiled, err := gojq.Compile(query)
		if err != nil {
			return fmt.Errorf("could not compile json query %q: %w", rawQuery, err)
		}
		e.jsonCompiled = append(e.jsonCompiled, compiled)
	}

	for _, dslExp := range e.DSL {
		if cached, err := cache.DSL().GetIFPresent(dslExp); err == nil && cached != nil {
			e.dslCompiled = append(e.dslCompiled, cached)
			continue
		}
		compiled, err := govaluate.NewEvaluableExpressionWithFunctions(dslExp, dsl.HelperFunctions)
		if err != nil {
			return &dsl.CompilationError{DslSignature: dslExp, WrappedError: err}
		}
		_ = cache.DSL().Set(dslExp, compiled)
		e.dslCompiled = append(e.dslCompiled, compiled)
	}

	// Matchers only validate XPath for an XPath matcher. Other extractor types
	// may carry a stray xpath value and should not fail on it.
	if e.extractorType == XPathExtractor {
		for _, query := range e.XPath {
			if _, err := xpath.Compile(query); err != nil {
				return fmt.Errorf("could not compile xpath %q: %w", query, err)
			}
		}
	}

	if e.IterateAll {
		if e.Part == "" {
			return fmt.Errorf("iterate-all extractor requires an explicit part holding the list to iterate")
		}
		if e.Internal {
			return fmt.Errorf("iterate-all is not supported for internal extractors: internal values are already collected as a list")
		}
		if e.extractorType == KValExtractor || e.extractorType == LLMExtractor {
			return fmt.Errorf("iterate-all is not supported for '%s' extractors", e.Type)
		}
	}

	if e.CaseInsensitive {
		if e.GetType() != KValExtractor {
			return fmt.Errorf("case-insensitive flag is supported only for 'kval' extractors (not '%s')", e.Type)
		}
		for i := range e.KVal {
			e.KVal[i] = strings.ToLower(e.KVal[i])
		}
	}

	return nil
}

// validateRegexGroup rejects a group index the pattern cannot produce.
//
// ExtractRegex skips any submatch where `len(match) < RegexGroup+1`, and
// FindAllStringSubmatch returns exactly NumSubexp()+1 entries, so a group
// beyond that count can never match anything. Without this the template
// compiles, runs, and silently extracts nothing — the failure mode is an
// empty result rather than an error, which is indistinguishable from "the
// pattern didn't match the target".
func validateRegexGroup(e *Extractor, compiled *regexp.Regexp, pattern string) error {
	if e.extractorType != RegexExtractor || e.RegexGroup == 0 {
		return nil
	}
	if groups := compiled.NumSubexp(); e.RegexGroup > groups {
		return fmt.Errorf(
			"regex extractor group %d is out of range for pattern %q, which has %d capture group(s)",
			e.RegexGroup, pattern, groups,
		)
	}
	return nil
}
