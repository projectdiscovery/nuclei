package http

import (
	"regexp"
	"slices"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
)

var (
	// Determines if request condition are needed by detecting the pattern _xxx
	reRequestCondition = regexp.MustCompile(`(?m)_\d+`)
)

// NeedsRequestCondition determines if request condition should be enabled
func (request *Request) NeedsRequestCondition() bool {
	for _, matcher := range request.Matchers {
		if checkRequestConditionExpressions(matcher.DSL...) {
			return true
		}
		if checkRequestConditionExpressions(matcher.Part) {
			return true
		}
		// an llm matcher compares responses through inputs, which is where it
		// references {{body_1}} and friends
		if checkRequestConditionInputs(matcher.Inputs...) {
			return true
		}
	}
	for _, extractor := range request.Extractors {
		if checkRequestConditionExpressions(extractor.DSL...) {
			return true
		}
		if checkRequestConditionExpressions(extractor.Part) {
			return true
		}
	}

	return false
}

func checkRequestConditionExpressions(expressions ...string) bool {
	return slices.ContainsFunc(expressions, func(expression string) bool {
		return reRequestCondition.MatchString(matchers.WithoutStringLiterals(expression))
	})
}

// checkRequestConditionInputs looks only at the placeholders of llm inputs, the
// same ones ResolveLLMInputs substitutes. Inputs are templates rather than DSL,
// so the text around a placeholder is never a reference.
func checkRequestConditionInputs(inputs ...string) bool {
	return slices.ContainsFunc(inputs, func(input string) bool {
		return slices.ContainsFunc(protocols.LLMInputPlaceholders(input), reRequestCondition.MatchString)
	})
}

