package matchers

import (
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/antchfx/htmlquery"
	"github.com/antchfx/xmlquery"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/xmldecl"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dslmarkers"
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
func (matcher *Matcher) MatchWordsWithOptions(corpus string, data map[string]interface{}, ctx *dsl.EvalContext) (bool, []string) {
	return matcher.MatchWordsAt(corpus, data, ctx, 0)
}

// MatchWordsAt matches words against a corpus that starts at byte position
// base of the full response, so Offset stays absolute when the response is
// matched in chunks.
func (matcher *Matcher) MatchWordsAt(corpus string, data map[string]interface{}, ctx *dsl.EvalContext, base int) (bool, []string) {
	// A hex matcher holds two kinds of word. One that decoded is a byte pattern,
	// folded on its ASCII letters only (see toLowerASCII). One that did not
	// decode is text, folded the way a plain word matcher folds it. So the corpus
	// is folded for the byte patterns first, and for the text words on first use.
	var textCorpus string
	textCorpusFolded := false
	// With Offset set, the corpus keeps its bytes so that offsets stay valid:
	// lowercasing can change the length, and the fold comparison below ignores
	// case instead.
	if matcher.CaseInsensitive && matcher.Offset == nil {
		if matcher.Encoding == "hex" {
			// The corpus is folded the way the hex words are; see toLowerASCII.
			corpus = toLowerASCII(corpus)
		} else if len(corpus) < 64 {
			// On a short corpus, the scan below costs more than it saves.
			corpus = strings.ToLower(corpus)
		} else if n, upper := asciiPrefixLen(corpus); n < len(corpus) {
			corpus = toLowerFrom(corpus, n, upper)
		} else if upper {
			// With many words, the cost of each word on the fold path is more
			// than the cost of one lowercase copy.
			if words := len(matcher.Words); words > 0 && words <= 32 && words <= len(corpus)/16 {
				return matcher.matchWordsFold(corpus, data, ctx)
			}
			corpus = toLowerASCII(corpus)
		}
		// Else the corpus is ASCII without upper case letters. It is already
		// in lowercase.
	}

	var matchedWords []string
	skippedEmpty := false
	evaluated := false
	// Iterate over all the words accepted as valid
	for i, word := range matcher.Words {
		if data == nil {
			data = make(map[string]interface{})
		}

		rawWord := word
		result, err := render.Render(render.Input{Text: word, Values: data, EvalContext: ctx})
		if err != nil {
			gologger.Warning().Msgf("Error while evaluating word matcher: %q", word)
			if matcher.condition == ANDCondition {
				return false, []string{}
			}
		} else {
			word = result.Text
		}
		// A word that carried a placeholder and rendered to nothing is not a
		// check: the empty string is contained in every corpus, so such a
		// matcher reports a finding on every target. A word written empty in the
		// template is a different case and keeps its always-true behavior.
		// A negative matcher skips the empty word so the remaining words decide
		// the condition. The end of the loop returns true for AND, and for a
		// matcher with no other words, so negation does not match every response.
		if word == "" && rawWord != "" {
			if matcher.Negative {
				skippedEmpty = true
				continue
			}
			if matcher.condition == ANDCondition {
				return false, []string{}
			}
			continue
		}
		evaluated = true
		corpusForWord := corpus
		if matcher.CaseInsensitive {
			if matcher.Encoding == "hex" && matcher.isHexWord(i) {
				// Fold the decoded bytes, never strings.ToLower; see toLowerASCII.
				word = toLowerASCII(word)
			} else {
				word = strings.ToLower(word)
				if matcher.Encoding == "hex" && matcher.Offset == nil {
					// A word that did not decode is text, so it is compared with the
					// corpus folded the way a plain word matcher folds it.
					if !textCorpusFolded {
						textCorpus = strings.ToLower(corpus)
						textCorpusFolded = true
					}
					corpusForWord = textCorpus
				}
			}
		}
		// Continue if the word doesn't match
		matched := matcher.matchStringAt(corpusForWord, word, base)
		if matcher.CaseInsensitive && matcher.Offset != nil {
			if matcher.Encoding == "hex" && matcher.isHexWord(i) {
				matched = matcher.matchFoldASCIIAt(corpus, word, base)
			} else {
				matched = matcher.matchFoldStringAt(corpus, word, base)
			}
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
	// Under AND every remaining word matched if the loop got here, so the
	// condition is true despite the skipped word. A matcher with no evaluated
	// word also returns true here, so Result stays false instead of matching
	// every response.
	if skippedEmpty && matcher.Negative && (matcher.condition == ANDCondition || !evaluated) {
		return true, matchedWords
	}
	if len(matchedWords) > 0 && matcher.MatchAll {
		return true, matchedWords
	}
	return false, []string{}
}

// matchWordsFold is MatchWordsAt for a case-insensitive matcher on an
// ASCII corpus that has upper case letters. The first word folds case during
// the search, so that a match does not need a lowercase copy of the corpus.
// The other words search a lowercase copy, because each fold search scans the
// corpus again. The loop is a copy of the loop in MatchWordsAt: a
// shared loop made all matchers slower.
func (matcher *Matcher) matchWordsFold(corpus string, data map[string]interface{}, ctx *dsl.EvalContext) (bool, []string) {
	// lowered is the lowercase copy of the corpus. The corpus is not empty, so
	// an empty lowered means that no copy exists yet.
	var lowered string

	var matchedWords []string
	skippedEmpty := false
	evaluated := false
	// Iterate over all the words accepted as valid
	for i, word := range matcher.Words {
		if data == nil {
			data = make(map[string]interface{})
		}

		rawWord := word
		result, err := render.Render(render.Input{Text: word, Values: data, EvalContext: ctx})
		if err != nil {
			gologger.Warning().Msgf("Error while evaluating word matcher: %q", word)
			if matcher.condition == ANDCondition {
				return false, []string{}
			}
		} else {
			word = result.Text
		}
		// A word that rendered to nothing matches every corpus, so it is skipped
		// here the same way it is in MatchWordsWithOptions.
		if word == "" && rawWord != "" {
			if matcher.Negative {
				skippedEmpty = true
				continue
			}
			if matcher.condition == ANDCondition {
				return false, []string{}
			}
			continue
		}
		evaluated = true
		word = strings.ToLower(word)

		var found bool
		if i == 0 {
			// An ASCII corpus cannot contain a word with other bytes.
			if isASCII(word) {
				found, lowered = containsFoldASCII(corpus, word)
			}
		} else {
			if lowered == "" {
				lowered = toLowerASCII(corpus)
			}
			found = strings.Contains(lowered, word)
		}
		// Continue if the word doesn't match
		if !found {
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
	// Under AND every remaining word matched if the loop got here, so the
	// condition is true despite the skipped word. A matcher with no evaluated
	// word also returns true here, so Result stays false instead of matching
	// every response.
	if skippedEmpty && matcher.Negative && (matcher.condition == ANDCondition || !evaluated) {
		return true, matchedWords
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

		// If the condition was an OR, return on the first match unless
		// match-all asks for every matched value.
		if matcher.condition == ORCondition && !matcher.MatchAll {
			return true, []string{binary}
		}

		matchedBinary = append(matchedBinary, binary)

		// If we are at the end of the words, return with true
		if len(matcher.Binary)-1 == i && !matcher.MatchAll {
			return true, matchedBinary
		}
	}
	if len(matchedBinary) > 0 && matcher.MatchAll {
		return true, matchedBinary
	}
	return false, []string{}
}

// hasExpressionMarkers reports whether the expression at index i still holds
// template markers. The answer is recorded when the matcher is compiled; a
// matcher built without compiling its expressions is checked here.
func (matcher *Matcher) hasExpressionMarkers(i int) bool {
	if i < len(matcher.dslMarkers) {
		return matcher.dslMarkers[i]
	}

	if i >= len(matcher.dslCompiled) {
		return false
	}

	return dslmarkers.HasMarkers(matcher.dslCompiled[i].String())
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

// matchFoldASCIIAt is matchFoldStringAt for a hex word, which is a byte
// pattern: it folds only ASCII letters, since EqualFold reads the bytes as
// UTF-8 and treats every invalid byte as the same character. needle is already
// folded.
func (matcher *Matcher) matchFoldASCIIAt(corpus, needle string, base int) bool {
	offset := *matcher.Offset - base
	if offset < 0 || offset > len(corpus) || offset+len(needle) > len(corpus) {
		return false
	}
	return toLowerASCII(corpus[offset:offset+len(needle)]) == needle
}

// MatchDSL matches on a generic map result
func (matcher *Matcher) MatchDSL(data map[string]interface{}) bool {
	return matcher.MatchDSLWithOptions(data, nil)
}

// MatchDSLWithOptions evaluates cached expressions with the current scan's policy.
func (matcher *Matcher) MatchDSLWithOptions(data map[string]interface{}, ctx *dsl.EvalContext) bool {
	logExpressionEvaluationFailure := func(matcherName string, err error) {
		gologger.Warning().Msgf("Could not evaluate expression: %s, error: %s", matcherName, err.Error())
	}

	// Iterate over all the expressions accepted as valid
	for i, compiledExpression := range matcher.dslCompiled {
		expression := compiledExpression
		source := expression.String()
		values := data
		if matcher.hasExpressionMarkers(i) {
			resolvedExpression, bindingSource, emptyNeedle, err := dslmarkers.ResolveForMatchWithSource(source, data, ctx)
			if err != nil {
				logExpressionEvaluationFailure(matcher.Name, err)
				if matcher.condition == ANDCondition {
					return false
				}
				continue
			}
			// An empty needle is not a check. A marker that rendered to the empty
			// string leaves contains(body, '') or regex(''), which is true for every
			// response, so the expression cannot decide a match: it is skipped
			// under or and fails under and. A negative matcher keeps the old path,
			// because inverting a match that was never a check would turn it into
			// one that matches everything.
			if emptyNeedle && !matcher.Negative {
				if matcher.condition == ANDCondition {
					return false
				}
				continue
			}
			// A resolved marker is a string, and compiling its literal again would
			// read a date-shaped value as a TIME constant, so the literal is bound
			// as a string parameter instead. A literal the template wrote stays a
			// TIME constant, as the expression language reads it.
			resolvedExpression, values = dslmarkers.BindTimeLiterals(bindingSource, resolvedExpression, data, compiledExpression.Vars())
			expression, err = govaluate.NewEvaluableExpressionWithFunctions(resolvedExpression, dsl.HelperFunctions)
			if err != nil {
				logExpressionEvaluationFailure(matcher.Name, err)
				if matcher.condition == ANDCondition {
					return false
				}
				continue
			}
		}

		result, err := dsl.EvalWithContext(expression, values, ctx)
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
			if matcher.condition == ANDCondition {
				return false
			}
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
			if matcher.condition == ANDCondition {
				return false, nil
			}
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

// asciiPrefixLen returns the length of the ASCII prefix of s, and whether that
// prefix has an upper case letter. It checks 8 bytes in each step.
func asciiPrefixLen(s string) (n int, upper bool) {
	const ones = 0x0101010101010101
	var up uint64
	i := 0
	for ; i+8 <= len(s); i += 8 {
		b := s[i : i+8]
		x := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
		if x&(0x80*ones) != 0 {
			break
		}
		// For an ASCII byte c, c+0x3f has the high bit set if c >= 'A', and
		// c+0x25 has it set if c > 'Z'. No byte carries into the next.
		up |= (x + (0x80-'A')*ones) &^ (x + (0x80-'Z'-1)*ones)
	}
	upper = up&(0x80*ones) != 0
	for ; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			break
		}
		if 'A' <= c && c <= 'Z' {
			upper = true
		}
	}
	return i, upper
}

// toLowerFrom returns strings.ToLower(s). The first n bytes of s must be
// ASCII, and upper tells if they have an upper case letter.
// The ASCII bytes are converted byte by byte, and the rest rune by rune, so
// the first n bytes are not checked for ASCII again.
func toLowerFrom(s string, n int, upper bool) string {
	if n == 0 {
		return strings.ToLower(s)
	}
	// Find the first byte that lowercasing changes, as strings.ToLower would.
	// Text that does not change is returned without a copy.
	first := -1
	for i := 0; upper && i < n; i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			first = i
			break
		}
	}
	if first < 0 {
		for i, r := range s[n:] {
			if r == utf8.RuneError {
				if _, width := utf8.DecodeRuneInString(s[n+i:]); width == 1 {
					// strings.ToLower replaces an invalid byte.
					first = n + i
					break
				}
			} else if unicode.ToLower(r) != r {
				first = n + i
				break
			}
		}
		if first < 0 {
			return s
		}
	}
	var b strings.Builder
	// A lowercase rune can be longer, as strings.Map allows for.
	b.Grow(len(s) + utf8.UTFMax)
	b.WriteString(s[:first])
	for i := first; i < n; i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	for _, r := range s[max(first, n):] {
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// isHexWord reports whether the word at i decoded from hex, so it is a byte
// pattern rather than text.
func (matcher *Matcher) isHexWord(i int) bool {
	return i < len(matcher.hexWords) && matcher.hexWords[i]
}

// isASCII reports whether s has only ASCII bytes.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// containsFoldASCII reports whether the ASCII string s contains word, with
// ASCII case folding. word must be lower case ASCII. If the search changes to
// a lowercase copy of s, it also returns that copy.
func containsFoldASCII(s, word string) (found bool, lowered string) {
	if word == "" {
		return true, ""
	}
	lower := word[0]
	upper := lower
	if 'a' <= lower && lower <= 'z' {
		upper -= 'a' - 'A'
	}
	// Many candidates, or candidates that share a long prefix with word, make
	// this search slower than strings.Contains. Search a lowercase copy when
	// the failed candidates pass 4 + 1/16 of the bytes passed, or the bytes
	// compared pass 8 + 1/8 of them.
	fails, compared := 0, 0
	// nextLower and nextUpper are the next positions of the first byte in
	// each case, -1 if there is none, or -2 before the first search. Each one
	// moves only after the search passes it.
	nextLower, nextUpper := -2, -2
	if upper == lower {
		nextUpper = -1
	}
	for i := 0; i+len(word) <= len(s); {
		if nextLower != -1 && nextLower < i {
			if nextLower = strings.IndexByte(s[i:], lower); nextLower >= 0 {
				nextLower += i
			}
		}
		if nextUpper != -1 && nextUpper < i {
			if nextUpper = strings.IndexByte(s[i:], upper); nextUpper >= 0 {
				nextUpper += i
			}
		}
		j := nextLower
		if j < 0 || (nextUpper >= 0 && nextUpper < j) {
			j = nextUpper
		}
		if j < 0 || j+len(word) > len(s) {
			return false, ""
		}
		k := 1
		for ; k < len(word); k++ {
			c := s[j+k]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != word[k] {
				break
			}
		}
		if k == len(word) {
			return true, ""
		}
		fails++
		if compared += k; fails > 4+(j>>4) || compared > 8+j/8 {
			lowered = toLowerASCII(s)
			// The search already ruled out every start before j.
			return strings.Contains(lowered[j:], word), lowered
		}
		i = j + 1
	}
	return false, ""
}

// toLowerASCII returns s with its ASCII upper case letters folded to lower
// case and every other byte left as it is. It converts 64 bytes at a time in a
// local buffer, so the cost does not depend on how many letters change. A hex
// word is a byte pattern, so it folds with this instead of strings.ToLower:
// that decodes the bytes as UTF-8, replaces each byte above 0x7F that is not
// part of a valid sequence with U+FFFD, and remaps the ones that are, so the
// pattern stops describing the bytes the template encoded.
func toLowerASCII(s string) string {
	pos := 0
	for pos < len(s) && (s[pos] < 'A' || s[pos] > 'Z') {
		pos++
	}
	if pos == len(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:pos])
	var buf [64]byte
	for pos < len(s) {
		n := copy(buf[:], s[pos:])
		for i, c := range buf[:n] {
			if 'A' <= c && c <= 'Z' {
				buf[i] = c + 'a' - 'A'
			}
		}
		b.Write(buf[:n])
		pos += n
	}
	return b.String()
}
