package matchers

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/cache"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dslmarkers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
)

// CompileMatchers performs the initial setup operation on a matcher
func (matcher *Matcher) CompileMatchers() error {
	var ok bool

	// Support hexadecimal encoding for matchers too. hexWords records which words
	// decoded to raw bytes, so matching folds those as bytes and the rest as text.
	// Preserve prior hexWords marks so recompiling (for example after cloning
	// from the compiled template cache) does not hex-decode already-decoded words.
	prevHexWords := matcher.hexWords
	matcher.hexWords = nil
	if matcher.Encoding == "hex" {
		matcher.hexWords = make([]bool, len(matcher.Words))
		for i, word := range matcher.Words {
			if i < len(prevHexWords) && prevHexWords[i] {
				matcher.hexWords[i] = true
				continue
			}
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
	if matcher.Part == "" && matcher.GetType() != DSLMatcher && matcher.GetType() != ErrorMatcher {
		matcher.Part = "body"
	}

	// Reset compiled slices so repeated calls to CompileMatchers are idempotent
	// and do not share backing arrays with cached templates.
	matcher.regexCompiled = nil
	matcher.offsetRegexCompiled = nil
	matcher.binaryDecoded = nil
	matcher.dslCompiled = nil
	matcher.dslMarkers = nil

	// Compile the regexes (with shared cache)
	for _, regex := range matcher.Regex {
		compiled, err := compileRegex(regex)
		if err != nil {
			return fmt.Errorf("could not compile regex: %s", regex)
		}
		matcher.regexCompiled = append(matcher.regexCompiled, compiled)

		if matcher.Offset != nil {
			offsetCompiled, err := compileOffsetRegex(regex, *matcher.Offset)
			if err != nil {
				return fmt.Errorf("could not compile regex: %s", regex)
			}
			matcher.offsetRegexCompiled = append(matcher.offsetRegexCompiled, offsetCompiled)
		}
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
		// The marker check depends on the expression text alone, so it is done
		// once here instead of on every evaluation.
		matcher.dslMarkers = append(matcher.dslMarkers, dslmarkers.HasMarkers(dslExpression))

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
		switch matcher.GetType() {
		case WordsMatcher:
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
		case ErrorMatcher:
			// Applied at MatchError time so reserved kinds (timeout/connection/any) stay intact.
		default:
			return fmt.Errorf("case-insensitive flag is supported only for 'word' and 'error' matchers (not '%s')", matcher.Type)
		}
	}
	return nil
}

// compileRegex compiles pattern through the shared regex cache
func compileRegex(pattern string) (*regexp.Regexp, error) {
	if cached, err := cache.Regex().GetIFPresent(pattern); err == nil && cached != nil {
		return cached, nil
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	_ = cache.Regex().Set(pattern, compiled)
	return compiled, nil
}

// compileOffsetRegex compiles the variant of pattern used when a matcher is
// pinned to a byte offset. The pattern is anchored so a single match attempt
// answers whether it matches at the requested position, and for offsets past
// the start of the corpus it also consumes the rune preceding the offset. That
// leading rune is matched against the real bytes of the corpus, so ^, \A, \b
// and \B keep seeing the context they would see during a normal scan.
func compileOffsetRegex(pattern string, offset int) (*regexp.Regexp, error) {
	anchored := `\A(?:` + pattern + `)`
	if offset > 0 {
		anchored = `\A(?s:.)(?:` + pattern + `)`
	}
	return compileRegex(anchored)
}

func hasTemplateMarkers(word string) bool {
	if open := strings.Index(word, marker.ParenthesisOpen); open >= 0 &&
		strings.Contains(word[open+len(marker.ParenthesisOpen):], marker.ParenthesisClose) {
		return true
	}
	return strings.Count(word, marker.General) >= 2
}

// NeedsPart returns true when the matcher requires a response part corpus.
func (matcher *Matcher) NeedsPart() bool {
	switch matcher.GetType() {
	case DSLMatcher, ErrorMatcher:
		return false
	case LLMMatcher:
		// an llm matcher with inputs compares whole responses instead of one part
		return len(matcher.Inputs) == 0
	default:
		return true
	}
}

// GetCondition returns the condition type of the matcher
// todo: the field should be exposed natively
func (matcher *Matcher) GetCondition() ConditionType {
	return matcher.condition
}
