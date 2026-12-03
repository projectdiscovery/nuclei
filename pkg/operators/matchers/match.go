package matchers

import (
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/antchfx/htmlquery"
	"github.com/antchfx/xmlquery"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

var (
	// showDSLErr controls whether to show hidden DSL errors or not
	showDSLErr = strings.EqualFold(os.Getenv("SHOW_DSL_ERRORS"), "true")
)

// MatchStatusCode matches a status code check against a corpus
func (matcher *Matcher) MatchStatusCode(statusCode int) bool {
	// Iterate over all the status codes accepted as valid
	//
	// Status codes don't support AND conditions.
	for _, status := range matcher.Status {
		// Continue if the status codes don't match
		if statusCode != status {
			continue
		}
		// Return on the first match.
		return true
	}
	return false
}

// MatchSize matches a size check against a corpus
func (matcher *Matcher) MatchSize(length int) bool {
	// Iterate over all the sizes accepted as valid
	//
	// Sizes codes don't support AND conditions.
	for _, size := range matcher.Size {
		// Continue if the size doesn't match
		if length != size {
			continue
		}
		// Return on the first match.
		return true
	}
	return false
}

// MatchWords matches a word check against a corpus.
func (matcher *Matcher) MatchWords(corpus string, data map[string]interface{}) (bool, []string) {
	return matcher.MatchWordsWithOptions(corpus, data, nil)
}

// MatchWordsWithOptions matches words with the current scan's DSL network policy.
func (matcher *Matcher) MatchWordsWithOptions(corpus string, data map[string]interface{}, options *types.Options) (bool, []string) {
	return matcher.MatchWordsAt(corpus, data, options, 0)
}

// MatchWordsAt matches words against a corpus that starts at byte position
// base of the full response, so Offset stays absolute when the response is
// matched in chunks.
func (matcher *Matcher) MatchWordsAt(corpus string, data map[string]interface{}, options *types.Options, base int) (bool, []string) {
	if matcher.CaseInsensitive && matcher.Offset == nil {
		corpus = strings.ToLower(corpus)
	}

	var matchedWords []string
	// Iterate over all the words accepted as valid
	for i, word := range matcher.Words {
		if data == nil {
			data = make(map[string]interface{})
		}

		result, err := render.Render(render.Input{Text: word, Values: data, Options: options})
		if err != nil {
			gologger.Warning().Msgf("Error while evaluating word matcher: %q", word)
			if matcher.condition == ANDCondition {
				return false, []string{}
			}
		} else {
			word = result.Text
		}
		if matcher.CaseInsensitive {
			word = strings.ToLower(word)
		}
		// Continue if the word doesn't match
		matched := matcher.matchStringAt(corpus, word, base)
		if matcher.CaseInsensitive && matcher.Offset != nil {
			matched = matcher.matchFoldStringAt(corpus, word, base)
		}
		if !matched {
			// If we are in an AND request and a match failed,
			// return false as the AND condition fails on any single mismatch.
			switch matcher.condition {
			case ANDCondition:
				return false, []string{}
			case ORCondition:
				continue
			}
		}

		// If the condition was an OR, return on the first match.
		if matcher.condition == ORCondition && !matcher.MatchAll {
			return true, []string{word}
		}
		matchedWords = append(matchedWords, word)

		// If we are at the end of the words, return with true
		if len(matcher.Words)-1 == i && !matcher.MatchAll {
			return true, matchedWords
		}
	}
	if len(matchedWords) > 0 && matcher.MatchAll {
		return true, matchedWords
	}
	return false, []string{}
}

// MatchRegex matches a regex check against a corpus
func (matcher *Matcher) MatchRegex(corpus string) (bool, []string) {
	return matcher.MatchRegexAt(corpus, 0)
}

// MatchRegexAt matches regexes against a corpus that starts at byte position
// base of the full response, so Offset stays absolute when the response is
// matched in chunks.
func (matcher *Matcher) MatchRegexAt(corpus string, base int) (bool, []string) {
	var matchedRegexes []string
	// Iterate over all the regexes accepted as valid
	for i, regex := range matcher.regexCompiled {
		currentMatches, matched := matcher.findRegexMatches(corpus, i, regex, base)
		if !matched {
			switch matcher.condition {
			case ANDCondition:
				return false, []string{}
			case ORCondition:
				continue
			}
		}

		// If the condition was an OR, return on the first match.
		if matcher.condition == ORCondition && !matcher.MatchAll {
			return true, currentMatches
		}
		matchedRegexes = append(matchedRegexes, currentMatches...)

		// If we are at the end of the regex, return with true
		if len(matcher.regexCompiled)-1 == i && !matcher.MatchAll {
			return true, matchedRegexes
		}
	}
	if len(matchedRegexes) > 0 && matcher.MatchAll {
		return true, matchedRegexes
	}
	return false, []string{}
}

func (matcher *Matcher) findRegexMatches(corpus string, index int, regex *regexp.Regexp, base int) ([]string, bool) {
	if matcher.Offset != nil {
		return matcher.findRegexMatchAtOffset(corpus, index, regex, *matcher.Offset-base)
	}

	// Literal prefix short-circuit
	rstr := regex.String()
	if !strings.Contains(rstr, "(?i") { // covers (?i) and (?i:
		if prefix, ok := regex.LiteralPrefix(); ok && prefix != "" {
			if !strings.Contains(corpus, prefix) {
				return nil, false
			}
		}
	}

	if matcher.condition == ORCondition && !matcher.MatchAll {
		m := regex.FindAllString(corpus, 1)
		if len(m) == 0 {
			return nil, false
		}
		return m, true
	}

	currentMatches := regex.FindAllString(corpus, -1)
	if len(currentMatches) == 0 {
		return nil, false
	}
	return currentMatches, true
}

// findRegexMatchAtOffset reports whether the regex has a match starting exactly
// at offset, which is matcher.Offset made relative to the corpus. Scanning the corpus for every match is both wasteful and
// wrong here: leftmost matching hides overlapping candidates, so a regex like
// `ab|b` against `ab` never reports the `b` starting at offset 1. Instead the
// anchored variant of the regex is run once over the corpus suffix that starts
// one rune before the offset, which keeps ^, \A and word boundaries evaluated
// against the original surrounding bytes.
func (matcher *Matcher) findRegexMatchAtOffset(corpus string, index int, regex *regexp.Regexp, offset int) ([]string, bool) {
	if offset < 0 || offset > len(corpus) {
		return nil, false
	}
	anchored := matcher.offsetRegex(index, regex, offset)
	if anchored == nil {
		return nil, false
	}

	start := offset
	if offset > 0 {
		_, backward := utf8.DecodeLastRuneInString(corpus[:offset])
		start = offset - backward
		// a match can only begin on a rune boundary, so an offset landing
		// inside a multi byte rune never matches
		if _, forward := utf8.DecodeRuneInString(corpus[start:]); forward != backward {
			return nil, false
		}
	}

	loc := anchored.FindStringIndex(corpus[start:])
	if loc == nil {
		return nil, false
	}
	return []string{corpus[offset : start+loc[1]]}, true
}

// offsetRegex returns the anchored variant of the regex at the given index,
// compiling it on demand when the matcher was not compiled with an offset or
// when the relative offset needs the other variant (offset 0 in a later chunk).
func (matcher *Matcher) offsetRegex(index int, regex *regexp.Regexp, offset int) *regexp.Regexp {
	sameVariant := matcher.Offset != nil && (*matcher.Offset > 0) == (offset > 0)
	if sameVariant && index >= 0 && index < len(matcher.offsetRegexCompiled) {
		return matcher.offsetRegexCompiled[index]
	}
	compiled, err := compileOffsetRegex(regex.String(), offset)
	if err != nil {
		return nil
	}
	return compiled
}

// MatchBinary matches a binary check against a corpus
func (matcher *Matcher) MatchBinary(corpus string) (bool, []string) {
	return matcher.MatchBinaryAt(corpus, 0)
}

// MatchBinaryAt matches binary values against a corpus that starts at byte
// position base of the full response, so Offset stays absolute when the
// response is matched in chunks.
func (matcher *Matcher) MatchBinaryAt(corpus string, base int) (bool, []string) {
	var matchedBinary []string
	// Iterate over all the words accepted as valid
	for i, binary := range matcher.binaryDecoded {
		if !matcher.matchStringAt(corpus, binary, base) {
			// If we are in an AND request and a match failed,
			// return false as the AND condition fails on any single mismatch.
			switch matcher.condition {
			case ANDCondition:
				return false, []string{}
			case ORCondition:
				continue
			}
		}

		// If the condition was an OR, return on the first match.
		if matcher.condition == ORCondition {
			return true, []string{binary}
		}

		matchedBinary = append(matchedBinary, binary)

		// If we are at the end of the words, return with true
		if len(matcher.Binary)-1 == i {
			return true, matchedBinary
		}
	}
	return false, []string{}
}

// matchStringAt reports whether needle is present in corpus, optionally pinned
// to matcher.Offset when that field is set. base is the position of corpus in
// the full response.
func (matcher *Matcher) matchStringAt(corpus, needle string, base int) bool {
	if matcher.Offset == nil {
		return strings.Contains(corpus, needle)
	}
	offset := *matcher.Offset - base
	if offset < 0 || offset > len(corpus) || offset+len(needle) > len(corpus) {
		return false
	}
	return corpus[offset:offset+len(needle)] == needle
}

// matchFoldStringAt compares the same number of Unicode code points at the
// configured byte offset without lowercasing the corpus and shifting offsets.
func (matcher *Matcher) matchFoldStringAt(corpus, needle string, base int) bool {
	offset := *matcher.Offset - base
	if offset < 0 || offset > len(corpus) {
		return false
	}
	end := offset
	for range needle {
		if end == len(corpus) {
			return false
		}
		_, size := utf8.DecodeRuneInString(corpus[end:])
		end += size
	}
	return strings.EqualFold(corpus[offset:end], needle)
}

// MatchDSL matches on a generic map result
func (matcher *Matcher) MatchDSL(data map[string]interface{}) bool {
	return matcher.MatchDSLWithOptions(data, nil)
}

// MatchDSLWithOptions evaluates cached expressions with the current scan's policy.
func (matcher *Matcher) MatchDSLWithOptions(data map[string]interface{}, options *types.Options) bool {
	logExpressionEvaluationFailure := func(matcherName string, err error) {
		gologger.Warning().Msgf("Could not evaluate expression: %s, error: %s", matcherName, err.Error())
	}

	// Iterate over all the expressions accepted as valid
	for i, expression := range matcher.dslCompiled {
		if varErr := expressions.ContainsUnresolvedVariables(expression.String()); varErr != nil {
			resolvedExpression, err := resolveDSLStringMarkers(expression.String(), data, options)
			if err != nil {
				logExpressionEvaluationFailure(matcher.Name, err)
				if matcher.condition == ANDCondition {
					return false
				}
				continue
			}
			expression, err = govaluate.NewEvaluableExpressionWithFunctions(resolvedExpression, dsl.HelperFunctions)
			if err != nil {
				logExpressionEvaluationFailure(matcher.Name, err)
				if matcher.condition == ANDCondition {
					return false
				}
				continue
			}
		}

		result, err := dsl.EvalWithOptions(expression, data, options)
		if err != nil {
			if matcher.condition == ANDCondition {
				return false
			}
			if !matcher.ignoreErr(err) {
				gologger.Warning().Msgf("[%s] %s", data["template-id"], err.Error())
			}
			continue
		}

		if boolResult, ok := result.(bool); !ok {
			gologger.Error().Label("WRN").Msgf("[%s] The return value of a DSL statement must return a boolean value.", data["template-id"])
			if matcher.condition == ANDCondition {
				return false
			}
			continue
		} else if !boolResult {
			// If we are in an AND request and a match failed,
			// return false as the AND condition fails on any single mismatch.
			switch matcher.condition {
			case ANDCondition:
				return false
			case ORCondition:
				continue
			}
		}

		// If the condition was an OR, return on the first match.
		if matcher.condition == ORCondition {
			return true
		}

		// If we are at the end of the dsl, return with true
		if len(matcher.dslCompiled)-1 == i {
			return true
		}
	}
	return false
}

// MatchXPath matches on a generic map result
func (matcher *Matcher) MatchXPath(corpus string) bool {
	if strings.HasPrefix(corpus, "<?xml") {
		matched, err := matcher.matchXML(corpus)
		if err == nil {
			return matched
		}
		// The document claims to be XML but is not well-formed XML.
		// XHTML pages routinely carry an XML declaration while using
		// HTML5 void elements and named entities, which a strict XML
		// parser rejects. Fall back to the HTML parser instead of
		// silently reporting no match.
	}
	return matcher.MatchHTML(corpus)
}

// MatchHTML matches items from HTML using XPath selectors
func (matcher *Matcher) MatchHTML(corpus string) bool {
	doc, err := htmlquery.Parse(strings.NewReader(corpus))
	if err != nil {
		return false
	}

	matches := 0

	for _, k := range matcher.XPath {
		nodes, err := htmlquery.QueryAll(doc, k)
		if err != nil {
			continue
		}

		// Continue if the xpath doesn't return any nodes
		if len(nodes) == 0 {
			// If we are in an AND request and a match failed,
			// return false as the AND condition fails on any single mismatch.
			switch matcher.condition {
			case ANDCondition:
				return false
			case ORCondition:
				continue
			}
		}

		// If the condition was an OR, return on the first match.
		if matcher.condition == ORCondition && !matcher.MatchAll {
			return true
		}

		matches = matches + len(nodes)
	}
	return matches > 0
}

// MatchXML matches items from XML using XPath selectors. Documents that
// cannot be parsed as XML never match.
func (matcher *Matcher) MatchXML(corpus string) bool {
	matched, _ := matcher.matchXML(corpus)
	return matched
}

// matchXML matches items from XML using XPath selectors and reports the
// parse error, if any, so that callers can fall back to the HTML parser for
// documents that only claim to be XML.
func (matcher *Matcher) matchXML(corpus string) (bool, error) {
	doc, err := xmlquery.Parse(strings.NewReader(corpus))
	if err != nil {
		return false, err
	}

	matches := 0

	for _, k := range matcher.XPath {
		nodes, err := xmlquery.QueryAll(doc, k)
		if err != nil {
			continue
		}

		// Continue if the xpath doesn't return any nodes
		if len(nodes) == 0 {
			// If we are in an AND request and a match failed,
			// return false as the AND condition fails on any single mismatch.
			switch matcher.condition {
			case ANDCondition:
				return false, nil
			case ORCondition:
				continue
			}
		}

		// If the condition was an OR, return on the first match.
		if matcher.condition == ORCondition && !matcher.MatchAll {
			return true, nil
		}
		matches = matches + len(nodes)
	}

	return matches > 0, nil
}

// ignoreErr checks if the error is to be ignored or not
// Reference: https://github.com/projectdiscovery/nuclei/issues/3950
func (m *Matcher) ignoreErr(err error) bool {
	if showDSLErr {
		return false
	}
	if stringsutil.ContainsAny(err.Error(), "No parameter", "error parsing argument value") {
		return true
	}
	return false
}
