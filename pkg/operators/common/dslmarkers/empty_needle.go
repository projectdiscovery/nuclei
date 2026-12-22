package dslmarkers

import (
	"regexp"
	"strings"
)

// checksWithEmptyNeedleResolved reports whether the expression does its check
// with one of the empty literals. Only a call that is the whole expression, under
// at most one leading "!", checks with its arguments: there an empty needle makes
// the call true for every response. Everywhere else the empty value is a value
// like any other, so '{{empty}}' == "" is an intentional empty-value comparison
// and the other terms of a compound expression still decide the match.
func checksWithEmptyNeedleResolved(expression, resolved string, emptySpans []textSpan) bool {
	if len(emptySpans) == 0 {
		return false
	}

	function, open, close, ok := soleCallParens(expression)
	if !ok {
		return false
	}

	arguments := callArguments(expression, open, close)
	needles := needleArguments(function, len(arguments))
	if len(needles) == 0 {
		return false
	}

	for _, index := range emptyNeedleArgumentIndexes(arguments, resolved, emptySpans) {
		if index < len(needles) && needles[index] {
			return true
		}
	}

	return false
}

// dropEmptyNeedles removes the arguments of a variadic needle call that rendered
// empty, so the needles that are still there decide the call, and reports whether
// the expression is left with nothing to check. A call that still has one needle
// left is a real check and is evaluated as written.
func dropEmptyNeedles(expression, resolved string, emptySpans []textSpan, data map[string]interface{}) (string, bool) {
	if len(emptySpans) == 0 {
		return resolved, false
	}

	// The analysis reads both texts with the names that resolve from the data
	// masked, so only a name nothing resolves counts as missing. The masks keep
	// every offset, and the returned expression is built from the original text.
	output := resolved
	expression = maskResolvableNames(expression, data)
	resolved = maskResolvableNames(resolved, data)

	// Resolve the call's argument values before deciding whether any of them is
	// an empty needle.
	checksWithEmptyNeedle := func(expression string, emptySpans []textSpan) bool {
		return checksWithEmptyNeedleResolved(expression, resolved, emptySpans)
	}

	function, open, close, ok := soleCallParens(expression)
	if !ok || !hasVariadicNeedles(function) {
		return output, checksWithEmptyNeedle(expression, emptySpans)
	}

	drop := make(map[int]struct{})
	for _, index := range emptyNeedleArgumentIndexes(callArguments(expression, open, close), resolved, emptySpans) {
		if index > 0 {
			drop[index] = struct{}{}
		}
	}
	if len(drop) == 0 {
		return output, false
	}

	_, resolvedOpen, resolvedClose, ok := soleCallParens(resolved)
	if !ok {
		return output, false
	}

	kept := 0
	var builder strings.Builder
	builder.WriteString(output[:resolvedOpen+1])
	for index, argument := range callArguments(resolved, resolvedOpen, resolvedClose) {
		if _, dropped := drop[index]; dropped {
			continue
		}
		if kept > 0 {
			builder.WriteString(", ")
		}
		builder.WriteString(strings.TrimSpace(output[argument.start:argument.end]))
		kept++
	}
	builder.WriteString(output[resolvedClose:])

	// Every needle went: the call has nothing to check, and the answer it gives
	// with the empty value in place is the one it keeps. Rewriting it to a call
	// without arguments would change that answer, and a negative matcher, which
	// is not skipped, would invert the wrong one.
	if kept <= 1 {
		return output, true
	}

	return builder.String(), false
}

// needleSpec says which arguments of a dsl call are needles: the text the call
// looks for, where an empty value makes the call true for every response.
type needleSpec struct {
	// at lists the argument indexes that are needles when the call takes a fixed
	// set of them. contains(body, needle) is {1}, regex(pattern, input) is {0}.
	at []int
	// fromSecond says every argument after the haystack is a needle, so an empty
	// one can be dropped and the needles that are left decide the call.
	fromSecond bool
}

// needleTable is the one place that says where a dsl call takes its needle.
// Every function dsl registers that takes one belongs here. A name missing from
// it is a call whose empty needle is trusted as a real check, which is how
// icontains and icontains_any kept matching every response after #8857 guarded
// their contains spellings. TestNeedleTableCoversDSLRegistry walks the dsl
// registry and fails when a needle-taking function is not listed, so a helper
// added to dsl cannot reopen that hole.
var needleTable = map[string]needleSpec{
	"contains":       {at: []int{1}},
	"icontains":      {at: []int{1}},
	"containsall":    {fromSecond: true},
	"containsany":    {fromSecond: true},
	"icontainsall":   {fromSecond: true},
	"icontainsany":   {fromSecond: true},
	"startswith":     {fromSecond: true},
	"endswith":       {fromSecond: true},
	"linestartswith": {fromSecond: true},
	"lineendswith":   {fromSecond: true},
	"regex":          {at: []int{0}},
	"regexall":       {at: []int{0}},
	"regexany":       {at: []int{0}},
}

// hasVariadicNeedles reports whether the call searches with every argument
// after the first one, each of which is a needle.
func hasVariadicNeedles(function string) bool {
	return needleTable[normalizeFunctionName(function)].fromSecond
}

// normalizeFunctionName removes the underscores dsl allows to be left out of
// its helper names, so contains_all and containsall name the same call.
func normalizeFunctionName(function string) string {
	return strings.ReplaceAll(function, "_", "")
}

// needleArguments reports, per argument of a search call, whether that argument
// is a needle: the text the call looks for. Only a needle that rendered empty
// makes a call true for every response. The same empty value in another
// argument is a value like any other, so contains('{{empty}}', 'patched') and
// regex('^$', '{{empty}}') are real checks and keep their answer.
func needleArguments(function string, count int) []bool {
	needles := make([]bool, count)
	spec := needleTable[normalizeFunctionName(function)]
	for index := 0; index < count; index++ {
		if spec.fromSecond && index > 0 {
			needles[index] = true
			continue
		}
		for _, position := range spec.at {
			if position == index {
				needles[index] = true
			}
		}
	}

	return needles
}

// callArguments returns the text spans of the arguments of the call whose
// parentheses are at open and close, split on the commas outside string
// literals and nested parentheses.
func callArguments(expression string, open, close int) []textSpan {
	var (
		arguments []textSpan
		depth     int
		quote     byte
		start     = open + 1
	)

	for index := open + 1; index < close; index++ {
		char := expression[index]
		switch {
		case char == '\\' && quote != 0:
			index++
		case char == '\'' || char == '"':
			if quote == 0 {
				quote = char
			} else if char == quote {
				quote = 0
			}
		case quote != 0:
		case char == '(':
			depth++
		case char == ')':
			depth--
		case char == ',' && depth == 0:
			arguments = append(arguments, textSpan{start: start, end: index})
			start = index + 1
		}
	}

	return append(arguments, textSpan{start: start, end: close})
}

// emptyNeedleArgumentIndexes returns the indexes of the arguments that rendered
// empty and hold one of the empty markers. The source arguments say which
// argument a marker belongs to; the resolved expression is the one the evaluator
// runs, so its values are the ones the helper gets.
func emptyNeedleArgumentIndexes(sourceArguments []textSpan, resolved string, emptySpans []textSpan) []int {
	_, resolvedOpen, resolvedClose, ok := soleCallParens(resolved)
	if !ok {
		return nil
	}
	resolvedArguments := callArguments(resolved, resolvedOpen, resolvedClose)
	if len(sourceArguments) != len(resolvedArguments) {
		return nil
	}

	var indexes []int
	for index, argument := range sourceArguments {
		if !argumentHasEmptySpan(argument, emptySpans) {
			continue
		}
		if empty, _ := emptyArgumentValue(resolved, resolvedArguments[index], nil); empty {
			indexes = append(indexes, index)
		}
	}

	return indexes
}

func argumentHasEmptySpan(argument textSpan, emptySpans []textSpan) bool {
	for _, span := range emptySpans {
		if span.start >= argument.start && span.end <= argument.end {
			return true
		}
	}

	return false
}

// emptyArgumentValue reports whether an argument evaluates to the empty string
// when the marked literals rendered empty, and whether one of those markers
// contributed to that empty value. A literal that was written empty on purpose
// is empty without a marker, so it only counts inside a helper that still has a
// rendered-empty marker elsewhere.
func emptyArgumentValue(expression string, argument textSpan, emptySpans []textSpan) (bool, bool) {
	start, end := trimSpan(expression, argument.start, argument.end)
	start, end = stripWrappingParens(expression, start, end)
	if start >= end {
		return false, false
	}

	if terms, ok := splitTopLevel(expression, start, end, '+'); ok {
		marker := false
		for _, term := range terms {
			empty, termMarker := emptyArgumentValue(expression, term, emptySpans)
			if !empty {
				return false, false
			}
			marker = marker || termMarker
		}
		return true, marker
	}

	if value, marker, ok := knownLiteralValue(expression, start, end, emptySpans); ok {
		return value == "", marker
	}

	return emptyHelperCallValue(expression, start, end, emptySpans)
}

func trimSpan(expression string, start, end int) (int, int) {
	for start < end && isSpaceByte(expression[start]) {
		start++
	}
	for end > start && isSpaceByte(expression[end-1]) {
		end--
	}

	return start, end
}

func hasSpan(spans []textSpan, start, end int) bool {
	for _, span := range spans {
		if span.start == start && span.end == end {
			return true
		}
	}

	return false
}

// knownLiteralValue returns the value of a string literal when it has no
// marker whose rendered value is unknown, and reports whether an empty marker
// is the reason it is empty.
func knownLiteralValue(expression string, start, end int, emptySpans []textSpan) (string, bool, bool) {
	if end-start < 2 {
		return "", false, false
	}
	first := expression[start]
	if (first != '\'' && first != '"') || expression[end-1] != first {
		return "", false, false
	}
	for index := start + 1; index < end-1; index++ {
		if expression[index] == '\\' {
			index++
			continue
		}
		if expression[index] == first {
			return "", false, false
		}
	}
	if hasSpan(emptySpans, start+1, end-1) {
		return "", true, true
	}
	content := expression[start+1 : end-1]
	if strings.Contains(content, "{{") {
		return "", false, false
	}
	return unescapeLiteralValue(content), false, true
}

// unescapeLiteralValue returns the value govaluate's lexer gives a string
// literal: a backslash escapes the character after it, which the lexer drops.
// The analyzer has to read literals the way the evaluator does, or a pattern like
// '\\A' is compiled as a literal backslash and an A here while the call receives
// the start-of-text anchor.
func unescapeLiteralValue(content string) string {
	if !strings.Contains(content, "\\") {
		return content
	}

	var builder strings.Builder
	builder.Grow(len(content))
	for index := 0; index < len(content); index++ {
		if content[index] == '\\' && index+1 < len(content) {
			index++
			builder.WriteByte(content[index])
			continue
		}
		builder.WriteByte(content[index])
	}

	return builder.String()
}

func knownStringValue(expression string, argument textSpan, emptySpans []textSpan) (string, bool, bool) {
	start, end := trimSpan(expression, argument.start, argument.end)
	start, end = stripWrappingParens(expression, start, end)
	if value, marker, ok := knownLiteralValue(expression, start, end, emptySpans); ok {
		return value, marker, true
	}
	if empty, marker := emptyArgumentValue(expression, textSpan{start: start, end: end}, emptySpans); empty {
		return "", marker, true
	}
	return "", false, false
}

// helperArity is the number of arguments a helper accepts. max is 0 when the
// helper takes any number above min.
type helperArity struct {
	min int
	max int
}

// emptyValueHelpers are the helpers whose value is empty when their first
// argument is. Each carries the argument counts dsl accepts, taken from the
// helper declarations in github.com/projectdiscovery/dsl, which are three kinds.
// A positional helper takes exactly its declared count. A helper declared by one
// signature takes at least its required arguments and tolerates more, so only its
// minimum is checked. A helper declared by several signatures takes one of them
// exactly. A call with a count the helper does not take is an evaluation error,
// so it cannot be read as an empty value.
var emptyValueHelpers = map[string]helperArity{
	"tolower": {1, 1}, "toupper": {1, 1}, "toslug": {1, 1}, "totitle": {1, 0},
	"trimspace": {1, 1}, "reverse": {1, 1}, "tostring": {1, 1},
	"base64": {1, 1}, "base64decode": {1, 1}, "urldecode": {1, 1},
	"hexdecode": {1, 1}, "unicodeencode": {1, 1}, "unicodedecode": {1, 1},
	"htmlunescape": {1, 1}, "sort": {1, 1}, "uniq": {1, 1},
	"repeat": {2, 2}, "urlencode": {1, 0}, "hexencode": {1, 2},
	"htmlescape": {1, 0}, "trim": {2, 2}, "trimleft": {2, 2},
	"trimright": {2, 2}, "trimprefix": {2, 2}, "trimsuffix": {2, 2},
	"removebadchars": {2, 2},
}

func emptyHelperCallValue(expression string, start, end int, emptySpans []textSpan) (bool, bool) {
	// A leading "!" negates the helper's string, which the evaluator rejects.
	// soleCallParens skips the "!" for the outer needle call, so it is refused
	// here rather than reading the argument as an empty value.
	if expression[start] == '!' {
		return false, false
	}

	function, open, close, ok := soleCallParens(expression[start:end])
	if !ok {
		return false, false
	}
	function = normalizeFunctionName(function)
	arguments := callArguments(expression[start:end], open, close)
	argument := func(index int) textSpan {
		return absoluteSpan(start, arguments[index])
	}

	if arity, ok := emptyValueHelpers[function]; ok {
		// A call with an argument count dsl does not accept fails to evaluate, so
		// its value is not empty: reading it as one would turn that failure into a
		// match.
		if len(arguments) < arity.min || arity.max != 0 && len(arguments) > arity.max {
			return false, false
		}
		// A helper whose other arguments name something the expression has to
		// resolve is an error when that name is missing, not an empty value:
		// dropping it would turn a matcher that failed into one that matches.
		// A literal, a number or a call built only from those is fine, a name at
		// any depth is not.
		for index := 1; index < len(arguments); index++ {
			if argumentNamesMissingValue(expression, argument(index)) {
				return false, false
			}
		}
		// repeat fails when its count is not a non-negative integer, so a call
		// with another count is an error, not an empty value.
		if function == "repeat" && !isNonNegativeIntegerArgument(expression, argument(1), emptySpans) {
			return false, false
		}
		return emptyArgumentValue(expression, argument(0), emptySpans)
	}

	switch function {
	case "concat":
		marker := false
		for index := range arguments {
			empty, argumentMarker := emptyArgumentValue(expression, argument(index), emptySpans)
			if !empty {
				return false, false
			}
			marker = marker || argumentMarker
		}
		return true, marker
	case "replace":
		if len(arguments) != 3 {
			return false, false
		}
		for index := 1; index < len(arguments); index++ {
			if argumentNamesMissingValue(expression, argument(index)) {
				return false, false
			}
		}
		return emptyReplaceValue(expression, argument(0), argument(1), argument(2), emptySpans)
	case "replaceregex":
		if len(arguments) != 3 {
			return false, false
		}
		return emptyReplaceRegexValue(expression, argument(0), argument(1), argument(2), emptySpans)
	default:
		return false, false
	}
}

// emptyReplaceValue follows strings.ReplaceAll for the cases where all three
// arguments are known, so replace('-', '-', '{{empty}}') is empty as well as
// replace('{{empty}}', '-', '_'). When an argument renders to something
// unknown, an empty input stays empty unless an empty old value is replaced
// with a non-empty string.
func emptyReplaceValue(expression string, input, old, replacement textSpan, emptySpans []textSpan) (bool, bool) {
	inputValue, inputMarker, inputKnown := knownStringValue(expression, input, emptySpans)
	oldValue, oldMarker, oldKnown := knownStringValue(expression, old, emptySpans)
	newValue, newMarker, newKnown := knownStringValue(expression, replacement, emptySpans)
	if inputKnown && oldKnown && newKnown {
		result := strings.ReplaceAll(inputValue, oldValue, newValue)
		return result == "", inputMarker || oldMarker || newMarker
	}

	inputEmpty, inputEmptyMarker := emptyArgumentValue(expression, input, emptySpans)
	if !inputEmpty {
		return false, false
	}
	oldEmpty, oldEmptyMarker := emptyArgumentValue(expression, old, emptySpans)
	newEmpty, newEmptyMarker := emptyArgumentValue(expression, replacement, emptySpans)
	if oldEmpty && !newEmpty {
		return false, false
	}
	return true, inputEmptyMarker || oldEmpty && oldEmptyMarker || newEmpty && newEmptyMarker
}

// isNonNegativeIntegerArgument reports whether the argument is a literal digit
// string, which repeat accepts as its count. A quoted count like '3' counts as
// well, because dsl reads the count with strconv.Atoi after toString.
func isNonNegativeIntegerArgument(expression string, argument textSpan, emptySpans []textSpan) bool {
	start, end := trimSpan(expression, argument.start, argument.end)
	start, end = stripWrappingParens(expression, start, end)
	raw := expression[start:end]
	// A quoted count is read as it stands; an unquoted one may also be a sum or
	// product of whole numbers, such as 1 + 2, which evaluates to a whole number.
	arithmetic := true
	if value, _, ok := knownLiteralValue(expression, start, end, emptySpans); ok {
		raw = value
		arithmetic = false
	}
	if raw == "" {
		return false
	}
	digits := false
	for index := 0; index < len(raw); index++ {
		char := raw[index]
		switch {
		case char >= '0' && char <= '9':
			digits = true
		case arithmetic && (char == '+' || char == '*' || char == '(' || char == ')' || isSpaceByte(char)):
		default:
			return false
		}
	}

	return digits
}

// emptyReplaceRegexValue follows regexp.ReplaceAllString, so the result is the
// replacement wherever the pattern matches and the input wherever it does not. An
// unknown pattern or replacement leaves the answer open, so it is not treated as
// an empty value.
func emptyReplaceRegexValue(expression string, input, pattern, replacement textSpan, emptySpans []textSpan) (bool, bool) {
	inputValue, inputMarker, inputKnown := knownStringValue(expression, input, emptySpans)
	if !inputKnown {
		return false, false
	}

	patternValue, patternMarker, patternKnown := knownStringValue(expression, pattern, emptySpans)
	if !patternKnown {
		return false, false
	}
	compiled, err := regexp.Compile(patternValue)
	if err != nil {
		return false, false
	}

	// Every argument is resolved before the call runs, so an unresolved
	// replacement is not an empty value: the call fails instead of returning "".
	replacementValue, replacementMarker, replacementKnown := knownStringValue(expression, replacement, emptySpans)
	if !replacementKnown {
		return false, false
	}

	// The replacement is expanded the way regexp.ReplaceAllString expands it, so
	// a group reference that does not participate is empty here too.
	return compiled.ReplaceAllString(inputValue, replacementValue) == "", inputMarker || patternMarker || replacementMarker
}

func stripWrappingParens(expression string, start, end int) (int, int) {
	for start < end {
		start = skipSpaces(expression, start)
		for end > start && isSpaceByte(expression[end-1]) {
			end--
		}
		if start >= end || expression[start] != '(' || expression[end-1] != ')' {
			break
		}
		if !parensWrapWhole(expression, start, end) {
			break
		}
		start++
		end--
	}
	return start, end
}

func parensWrapWhole(expression string, start, end int) bool {
	depth := 0
	var quote byte
	for index := start; index < end; index++ {
		char := expression[index]
		switch {
		case char == '\\' && quote != 0:
			index++
		case char == '\'' || char == '"':
			if quote == 0 {
				quote = char
			} else if char == quote {
				quote = 0
			}
		case quote != 0:
		case char == '(':
			depth++
		case char == ')':
			depth--
			if depth < 0 || depth == 0 && index != end-1 {
				return false
			}
		}
	}
	return depth == 0
}

// splitTopLevel splits the span on separator bytes that sit outside string
// literals and parentheses.
func splitTopLevel(expression string, start, end int, separator byte) ([]textSpan, bool) {
	var (
		spans     []textSpan
		depth     int
		quote     byte
		termStart = start
		found     bool
	)
	for index := start; index < end; index++ {
		char := expression[index]
		switch {
		case char == '\\' && quote != 0:
			index++
		case char == '\'' || char == '"':
			if quote == 0 {
				quote = char
			} else if char == quote {
				quote = 0
			}
		case quote != 0:
		case char == '(':
			depth++
		case char == ')':
			if depth > 0 {
				depth--
			}
		case char == separator && depth == 0:
			spans = append(spans, textSpan{start: termStart, end: index})
			termStart = index + 1
			found = true
		}
	}
	if !found {
		return nil, false
	}
	return append(spans, textSpan{start: termStart, end: end}), true
}

func absoluteSpan(offset int, span textSpan) textSpan {
	return textSpan{start: offset + span.start, end: offset + span.end}
}

// soleCallParens returns the offsets of the parentheses of the one call the
// expression makes, when the expression is that call under at most one leading
// "!".
func soleCallParens(expression string) (string, int, int, bool) {
	start := 0
	for start < len(expression) && isSpaceByte(expression[start]) {
		start++
	}
	if start < len(expression) && expression[start] == '!' {
		start++
		for start < len(expression) && isSpaceByte(expression[start]) {
			start++
		}
	}

	// Parentheses around the whole expression do not change what it checks with,
	// so (contains(body, '{{empty}}')) is the same question as the bare call. The
	// ones in front are counted and the ones behind have to match.
	wrapping := 0
	for {
		start = skipSpaces(expression, start)
		if start >= len(expression) || expression[start] != '(' {
			break
		}
		start++
		wrapping++
	}

	callName := start
	name := start
	for name < len(expression) && isIdentifierByte(expression[name]) {
		name++
	}
	if name == start {
		return "", 0, 0, false
	}
	function := expression[callName:name]
	for name < len(expression) && isSpaceByte(expression[name]) {
		name++
	}
	if name >= len(expression) || expression[name] != '(' {
		return "", 0, 0, false
	}

	depth := 0
	var quote byte
	for index := name; index < len(expression); index++ {
		char := expression[index]
		switch char {
		case '\\':
			if quote != 0 {
				index++
			}
		case '\'', '"':
			if quote == 0 {
				quote = char
			} else if char == quote {
				quote = 0
			}
		case '(':
			if quote == 0 {
				depth++
			}
		case ')':
			if quote != 0 {
				break
			}
			depth--
			if depth == 0 {
				closing := 0
				rest := skipSpaces(expression, index+1)
				for rest < len(expression) && expression[rest] == ')' {
					rest = skipSpaces(expression, rest+1)
					closing++
				}
				if rest != len(expression) || closing != wrapping {
					return "", 0, 0, false
				}
				return function, name, index, true
			}
		}
	}

	return "", 0, 0, false
}

// skipSpaces returns the offset of the first byte at or after start that is not
// a space.
func skipSpaces(expression string, start int) int {
	for start < len(expression) && isSpaceByte(expression[start]) {
		start++
	}

	return start
}

func isSpaceByte(char byte) bool {
	return char == ' ' || char == '\t' || char == '\n' || char == '\r'
}

func isIdentifierByte(char byte) bool {
	return char == '_' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
}

// argumentNamesMissingValue reports whether the argument names something the
// expression has to resolve, at any depth: a bare name such as the cutset in
// trim('{{empty}}', cutset), or a nested call that holds one, such as the cutset
// in trim('{{empty}}', trim(cutset)). A name the expression cannot resolve is
// what makes the call fail rather than render empty. Quoted literals and numbers
// are values the helper can use as they stand, so they do not count.
func argumentNamesMissingValue(expression string, argument textSpan) bool {
	start, end := trimSpan(expression, argument.start, argument.end)
	if start >= end {
		return false
	}

	for index := start; index < end; index++ {
		char := expression[index]
		if char == '\'' || char == '"' {
			for index++; index < end && expression[index] != char; index++ {
				if expression[index] == '\\' {
					index++
				}
			}
			continue
		}
		// A number is a literal the call can use, not a name it has to resolve.
		if char >= '0' && char <= '9' {
			for index < end && expression[index] >= '0' && expression[index] <= '9' {
				index++
			}
			index--
			continue
		}
		if !isIdentifierByte(char) {
			continue
		}

		nameStart := index
		for index < end && isIdentifierByte(expression[index]) {
			index++
		}
		name := expression[nameStart:index]
		index--
		if name == "true" || name == "false" {
			continue
		}

		// A name the call itself uses is the helper, not a value it resolves.
		next := index + 1
		for next < end && isSpaceByte(expression[next]) {
			next++
		}
		if next < end && expression[next] == '(' {
			continue
		}

		return true
	}

	return false
}
