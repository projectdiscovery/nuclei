package matchers

import (
	"os"
	"strings"

	"github.com/antchfx/htmlquery"
	"github.com/antchfx/xmlquery"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/xmldecl"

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
	if matcher.CaseInsensitive {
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
		if !strings.Contains(corpus, word) {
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
	var matchedRegexes []string
	// Iterate over all the regexes accepted as valid
	for i, regex := range matcher.regexCompiled {
		// Literal prefix short-circuit
		rstr := regex.String()
		if !strings.Contains(rstr, "(?i") { // covers (?i) and (?i:
			if prefix, ok := regex.LiteralPrefix(); ok && prefix != "" {
				if !strings.Contains(corpus, prefix) {
					switch matcher.condition {
					case ANDCondition:
						return false, []string{}
					case ORCondition:
						continue
					}
				}
			}
		}

		// Fast OR-path: return first match without full scan
		if matcher.condition == ORCondition && !matcher.MatchAll {
			m := regex.FindAllString(corpus, 1)
			if len(m) == 0 {
				continue
			}
			return true, m
		}

		// Single scan: get all matches directly
		currentMatches := regex.FindAllString(corpus, -1)
		if len(currentMatches) == 0 {
			switch matcher.condition {
			case ANDCondition:
				return false, []string{}
			case ORCondition:
				continue
			}
		}

		// If the condition was an OR (and MatchAll true), we still need to gather all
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

// MatchBinary matches a binary check against a corpus
func (matcher *Matcher) MatchBinary(corpus string) (bool, []string) {
	var matchedBinary []string
	// Iterate over all the words accepted as valid
	for i, binary := range matcher.binaryDecoded {
		if !strings.Contains(corpus, binary) {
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

// MatchError matches request execution errors exposed on the event map.
//
// Errors values may be:
//   - kinds: timeout, connection, connect, any, * (classify via error_type / timeout)
//   - any other string: substring match against the error message
//
// An empty Errors list matches any request error. Condition (and/or), MatchAll,
// and CaseInsensitive apply the same way as word matchers.
func (matcher *Matcher) MatchError(data map[string]interface{}) (bool, []string) {
	errVal, ok := data["error"]
	if !ok || errVal == nil {
		return false, []string{}
	}
	errStr, _ := errVal.(string)
	if errStr == "" {
		return false, []string{}
	}

	if len(matcher.Errors) == 0 {
		return true, []string{errStr}
	}

	corpus := errStr
	if matcher.CaseInsensitive {
		corpus = strings.ToLower(corpus)
	}

	errType, _ := data["error_type"].(string)
	isTimeout, _ := data["timeout"].(bool)

	var matched []string
	for i, item := range matcher.Errors {
		item = strings.TrimSpace(item)
		if item == "" {
			if matcher.condition == ANDCondition {
				return false, []string{}
			}
			continue
		}

		okMatch, snippet := matcher.matchErrorItem(item, errStr, corpus, errType, isTimeout)
		if !okMatch {
			if matcher.condition == ANDCondition {
				return false, []string{}
			}
			continue
		}

		if matcher.condition == ORCondition && !matcher.MatchAll {
			return true, []string{snippet}
		}
		matched = append(matched, snippet)

		if len(matcher.Errors)-1 == i && !matcher.MatchAll {
			return true, matched
		}
	}
	if len(matched) > 0 && matcher.MatchAll {
		return true, matched
	}
	return false, []string{}
}

func (matcher *Matcher) matchErrorItem(item, errStr, corpus, errType string, isTimeout bool) (bool, string) {
	switch strings.ToLower(item) {
	case "timeout":
		if isTimeout || errType == "timeout" {
			return true, item
		}
	case "connection", "connect":
		if errType == "connection" {
			return true, item
		}
	case "any", "*":
		return true, errStr
	default:
		needle := item
		if matcher.CaseInsensitive {
			needle = strings.ToLower(item)
		}
		if strings.Contains(corpus, needle) {
			return true, item
		}
	}
	return false, ""
}

// MatchXPath matches on a generic map result
func (matcher *Matcher) MatchXPath(corpus string) bool {
	if xmldecl.Has(corpus) {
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
