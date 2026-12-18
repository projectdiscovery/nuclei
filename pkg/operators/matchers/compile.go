package matchers

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/cache"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
)

// CompileMatchers performs the initial setup operation on a matcher
func (matcher *Matcher) CompileMatchers() error {
	var ok bool

	// Support hexadecimal encoding for matchers too. hexWords records which words
	// decoded to raw bytes, so matching folds those as bytes and the rest as text.
	matcher.hexWords = nil
	if matcher.Encoding == "hex" {
		matcher.hexWords = make([]bool, len(matcher.Words))
		for i, word := range matcher.Words {
			// A word that does not decode is left as written. Published templates
			// set encoding: hex next to plain words ("xfiles", "SQLDB2RA") and next
			// to odd-length byte prefixes ("030000130ed"), so refusing them breaks
			// real templates at load; the hex text simply matches as text.
			if decoded, err := hex.DecodeString(word); err == nil && len(decoded) > 0 {
				matcher.Words[i] = string(decoded)
				matcher.hexWords[i] = true
			}
		}
	}

	// Set up the matcher type
	computedType, err := toMatcherTypes(matcher.GetType().String())
	if err != nil {
		return fmt.Errorf("unknown matcher type specified: %s", matcher.Type)
	}

	matcher.matcherType = computedType

	// Validate the matcher structure
	if err := matcher.Validate(); err != nil {
		return err
	}

	// An unknown encoding used to be ignored, so the word kept its encoded form
	// and could never match the decoded bytes. Only hex is implemented, and a
	// spelling like HEX or "hex " is a typo, not a request for something else.
	if matcher.Encoding != "" && matcher.Encoding != "hex" {
		return fmt.Errorf("unknown encoding specified: %s", matcher.Encoding)
	}

	// A negative size can never equal a response length, so the matcher would
	// silently never match and read like the target not having the expected body.
	if matcher.matcherType == SizeMatcher {
		for _, size := range matcher.Size {
			if size < 0 {
				return fmt.Errorf("size matcher value cannot be negative: %d", size)
			}
		}
	}

	// By default, match on body if user hasn't provided any specific items
	if matcher.Part == "" && matcher.GetType() != DSLMatcher {
		matcher.Part = "body"
	}

	// Compile the regexes (with shared cache)
	for _, regex := range matcher.Regex {
		if cached, err := cache.Regex().GetIFPresent(regex); err == nil && cached != nil {
			matcher.regexCompiled = append(matcher.regexCompiled, cached)
			continue
		}
		compiled, err := regexp.Compile(regex)
		if err != nil {
			return fmt.Errorf("could not compile regex: %s", regex)
		}
		_ = cache.Regex().Set(regex, compiled)
		matcher.regexCompiled = append(matcher.regexCompiled, compiled)
	}

	// Compile and validate binary Values in matcher
	for _, value := range matcher.Binary {
		if decoded, err := hex.DecodeString(value); err != nil {
			return fmt.Errorf("could not hex decode binary: %s", value)
		} else {
			matcher.binaryDecoded = append(matcher.binaryDecoded, string(decoded))
		}
	}

	// Compile the dsl expressions (with shared cache)
	for _, dslExpression := range matcher.DSL {
		if cached, err := cache.DSL().GetIFPresent(dslExpression); err == nil && cached != nil {
			matcher.dslCompiled = append(matcher.dslCompiled, cached)
			continue
		}
		compiledExpression, err := govaluate.NewEvaluableExpressionWithFunctions(dslExpression, dsl.HelperFunctions)
		if err != nil {
			return &dsl.CompilationError{DslSignature: dslExpression, WrappedError: err}
		}
		_ = cache.DSL().Set(dslExpression, compiledExpression)
		matcher.dslCompiled = append(matcher.dslCompiled, compiledExpression)
	}

	// Set up the condition type, if any.
	if matcher.Condition != "" {
		matcher.condition, ok = ConditionTypes[matcher.Condition]
		if !ok {
			return fmt.Errorf("unknown condition specified: %s", matcher.Condition)
		}
	} else {
		matcher.condition = ORCondition
	}

	if matcher.CaseInsensitive {
		if matcher.GetType() != WordsMatcher {
			return fmt.Errorf("case-insensitive flag is supported only for 'word' matchers (not '%s')", matcher.Type)
		}
		for i, word := range matcher.Words {
			if matcher.isHexWord(i) && !hasTemplateMarkers(word) {
				// A word that decoded is a byte pattern; see toLowerASCII. A word
				// carrying a marker is left as written: folding it would fold the
				// marker's own argument, so it renders a different value.
				matcher.Words[i] = toLowerASCII(word)
				continue
			}
			// A word that did not decode is text, so it keeps the plain word fold.
			// Preserve casing for words containing placeholders or DSL expressions
			// so variable names and helper arguments resolve before lowercasing at match time.
			if !hasTemplateMarkers(word) {
				matcher.Words[i] = strings.ToLower(word)
			}
		}
	}
	return nil
}

func hasTemplateMarkers(word string) bool {
	if open := strings.Index(word, marker.ParenthesisOpen); open >= 0 &&
		strings.Contains(word[open+len(marker.ParenthesisOpen):], marker.ParenthesisClose) {
		return true
	}
	return strings.Count(word, marker.General) >= 2
}

// GetType returns the condition type of the matcher
// todo: the field should be exposed natively
func (matcher *Matcher) GetCondition() ConditionType {
	return matcher.condition
}
