package matchers

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

var dslStringMarkerRegex = regexp.MustCompile(`\{\{([^{}]+)\}\}`)

// dslStringMarker represents a span of an unresolved DSL expression within a
// string literal.
type dslStringMarker struct {
	start int
	end   int
	expr  string
	quote byte
}

type textSpan struct {
	start int
	end   int
}

type stringLiteralSpan struct {
	start int
	end   int
	quote byte
}

// resolveDSLStringMarkers replaces the template markers inside the string
// literals of a DSL expression with the values they name, escaped for the
// literal they sit in, so the expression can be compiled again with the values
// in place. It also reports whether the expression checks with an empty needle,
// which happens when a marker that rendered to the empty string is the argument
// of the one call the expression makes.
func resolveDSLStringMarkers(expression string, data map[string]interface{}, options *types.Options) (string, bool, error) {
	// Resolve only marker spans already present in the compiled DSL source.
	// Values are escaped for the surrounding string literal before recompilation.
	stringSpans := findStringLiteralSpans(expression)
	markers, err := findDSLStringMarkers(expression, data, stringSpans)
	if err != nil {
		return "", false, err
	}

	if len(markers) == 0 {
		return "", false, fmt.Errorf("unresolved DSL placeholders must be inside string literals")
	}

	sort.Slice(markers, func(i, j int) bool {
		return markers[i].start > markers[j].start
	})

	resolved := expression
	type literalState struct {
		covered  int
		nonEmpty bool
	}
	literalStates := make(map[textSpan]*literalState)
	for _, marker := range markers {
		result, err := render.Render(render.Input{
			Text:    "{{" + marker.expr + "}}",
			Values:  data,
			Options: options,
		})
		if err != nil {
			return "", false, err
		}

		// A literal whose markers are its whole content renders to nothing when
		// every marker is empty, which leaves an empty needle behind. A literal
		// with text of its own keeps that text as the needle, so it is still a
		// real check.
		if span, ok := stringLiteralForSpan(stringSpans, marker.start, marker.end); ok {
			key := textSpan{start: span.start, end: span.end}
			state := literalStates[key]
			if state == nil {
				state = &literalState{}
				literalStates[key] = state
			}
			state.covered += marker.end - marker.start
			if result.Text != "" {
				state.nonEmpty = true
			}
		}

		replacement := expressions.EscapeStringValue(result.Text, marker.quote)
		resolved = resolved[:marker.start] + replacement + resolved[marker.end:]
	}

	var emptySpans []textSpan
	for _, span := range stringSpans {
		key := textSpan{start: span.start, end: span.end}
		if state := literalStates[key]; state != nil && state.covered == span.end-span.start && !state.nonEmpty {
			emptySpans = append(emptySpans, key)
		}
	}

	rewritten, emptyNeedle := dropEmptyNeedles(expression, resolved, emptySpans)

	return rewritten, emptyNeedle, nil
}

// checksWithEmptyNeedle reports whether the expression does its check with one of
// the empty literals. Only a call that is the whole expression, under at most one
// leading "!", checks with its arguments: there an empty needle makes the call
// true for every response. Everywhere else the empty value is a value like any
// other, so '{{empty}}' == "" is an intentional empty-value comparison and the
// other terms of a compound expression still decide the match.
func checksWithEmptyNeedle(expression string, emptySpans []textSpan) bool {
	if len(emptySpans) == 0 {
		return false
	}

	function, open, close, ok := soleCallParens(expression)
	if !ok {
		return false
	}

	arguments := callArguments(expression, open, close)
	needles := needleArguments(function)
	if len(needles) == 0 {
		return false
	}

	for _, index := range emptyLiteralArguments(expression, arguments, emptySpans) {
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
func dropEmptyNeedles(expression, resolved string, emptySpans []textSpan) (string, bool) {
	if len(emptySpans) == 0 {
		return resolved, false
	}

	function, open, close, ok := soleCallParens(expression)
	if !ok || !hasVariadicNeedles(function) {
		return resolved, checksWithEmptyNeedle(expression, emptySpans)
	}

	drop := make(map[int]struct{})
	for _, index := range emptyLiteralArguments(expression, callArguments(expression, open, close), emptySpans) {
		if index > 0 {
			drop[index] = struct{}{}
		}
	}
	if len(drop) == 0 {
		return resolved, false
	}

	_, resolvedOpen, resolvedClose, ok := soleCallParens(resolved)
	if !ok {
		return resolved, false
	}

	kept := 0
	var builder strings.Builder
	builder.WriteString(resolved[:resolvedOpen+1])
	for index, argument := range callArguments(resolved, resolvedOpen, resolvedClose) {
		if _, dropped := drop[index]; dropped {
			continue
		}
		if kept > 0 {
			builder.WriteString(", ")
		}
		builder.WriteString(strings.TrimSpace(resolved[argument.start:argument.end]))
		kept++
	}
	builder.WriteString(resolved[resolvedClose:])

	// Every needle went: the call has nothing to check, and the answer it gives
	// with the empty value in place is the one it keeps. Rewriting it to a call
	// without arguments would change that answer, and a negative matcher, which
	// is not skipped, would invert the wrong one.
	if kept <= 1 {
		return resolved, true
	}

	return builder.String(), false
}

// hasVariadicNeedles reports whether the call searches with every argument
// after the first one, each of which is a needle.
func hasVariadicNeedles(function string) bool {
	switch function {
	case "contains_all", "contains_any", "starts_with", "ends_with", "line_starts_with", "line_ends_with":
		return true
	}

	return false
}

// needleArguments reports, per argument of a search call, whether that argument
// is a needle: the text the call looks for. Only a needle that rendered empty
// makes a call true for every response. The same empty value in another
// argument is a value like any other, so contains('{{empty}}', 'patched') and
// regex('^$', '{{empty}}') are real checks and keep their answer.
func needleArguments(function string) []bool {
	switch function {
	case "contains":
		return needlesAt(1)
	case "regex", "regex_all", "regex_any":
		return needlesAt(0)
	}

	return nil
}

// needlesAt marks the given argument positions as needles, and every position
// after the first one for a call that takes any number of needles.
func needlesAt(positions ...int) []bool {
	needles := make([]bool, positions[len(positions)-1]+2)
	for _, position := range positions {
		needles[position] = true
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

// emptyLiteralArguments returns the indexes of the arguments that are exactly a
// string literal which rendered empty, or a helper call around one that renders
// empty. A literal that holds the empty marker next to text of its own is a value
// like any other: '{{e}}' is an empty needle, '{{e}}' + 'admin' is not.
func emptyLiteralArguments(expression string, arguments []textSpan, emptySpans []textSpan) []int {
	var indexes []int
	for index, argument := range arguments {
		if isEmptyLiteralArgument(expression, argument, emptySpans) {
			indexes = append(indexes, index)
		}
	}

	return indexes
}

func isEmptyLiteralArgument(expression string, argument textSpan, emptySpans []textSpan) bool {
	start, end := trimSpan(expression, argument.start, argument.end)
	if start >= end {
		return false
	}

	first := expression[start]
	if (first == '\'' || first == '"') && end-start >= 2 && expression[end-1] == first {
		return hasSpan(emptySpans, start+1, end-1)
	}

	return isEmptyHelperCall(expression, start, end, emptySpans)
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

func isEmptyHelperCall(expression string, start, end int, emptySpans []textSpan) bool {
	function, open, close, ok := soleCallParens(expression[start:end])
	if !ok {
		return false
	}
	arguments := callArguments(expression[start:end], open, close)
	switch function {
	case "to_lower", "tolower", "to_upper", "toupper",
		"trim_space", "trimspace", "reverse":
		if len(arguments) != 1 {
			return false
		}
		return isEmptyLiteralArgument(expression, absoluteSpan(start, arguments[0]), emptySpans)
	case "trim", "trim_left", "trimleft", "trim_right", "trimright",
		"trim_prefix", "trimprefix", "trim_suffix", "trimsuffix":
		if len(arguments) < 1 {
			return false
		}
		return isEmptyLiteralArgument(expression, absoluteSpan(start, arguments[0]), emptySpans)
	case "concat":
		for _, argument := range arguments {
			if !isEmptyLiteralArgument(expression, absoluteSpan(start, argument), emptySpans) {
				return false
			}
		}
		return true
	default:
		return false
	}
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

func findDSLStringMarkers(expression string, data map[string]interface{}, stringSpans []stringLiteralSpan) ([]dslStringMarker, error) {
	var markers []dslStringMarker
	var occupiedSpans []textSpan

	seenComplex := make(map[string]struct{})

	for _, expr := range expressions.FindExpressions(expression, "{{", "}}", data) {
		if _, ok := seenComplex[expr]; ok {
			continue
		}
		seenComplex[expr] = struct{}{}

		marker := "{{" + expr + "}}"
		for start := 0; ; {
			index := strings.Index(expression[start:], marker)
			if index < 0 {
				break
			}

			index += start
			end := index + len(marker)

			stringSpan, ok := stringLiteralForSpan(stringSpans, index, end)
			if !ok {
				return nil, fmt.Errorf("unresolved DSL placeholder %q is not inside a string literal", expr)
			}

			got := dslStringMarker{start: index, end: end, expr: expr, quote: stringSpan.quote}
			markers = append(markers, got)
			occupiedSpans = append(occupiedSpans, textSpan{start: index, end: end})
			start = end
		}
	}

	for _, match := range dslStringMarkerRegex.FindAllStringSubmatchIndex(expression, -1) {
		if len(match) < 4 || markerWithinSpans(match[0], match[1], occupiedSpans) {
			continue
		}

		stringSpan, ok := stringLiteralForSpan(stringSpans, match[0], match[1])
		if !ok {
			return nil, fmt.Errorf("unresolved DSL placeholder %q is not inside a string literal", expression[match[2]:match[3]])
		}

		markers = append(markers, dslStringMarker{
			start: match[0],
			end:   match[1],
			expr:  expression[match[2]:match[3]],
			quote: stringSpan.quote,
		})
	}

	return markers, nil
}

func markerWithinSpans(start, end int, spans []textSpan) bool {
	for _, span := range spans {
		if start >= span.start && end <= span.end {
			return true
		}
	}

	return false
}

func findStringLiteralSpans(expression string) []stringLiteralSpan {
	var spans []stringLiteralSpan
	var quote byte
	start := 0
	escaped := false

	for i := 0; i < len(expression); i++ {
		char := expression[i]
		if escaped {
			escaped = false
			continue
		}

		if char == '\\' {
			escaped = true
			continue
		}

		if quote != 0 {
			if char == quote {
				spans = append(spans, stringLiteralSpan{start: start, end: i, quote: quote})
				quote = 0
			}
			continue
		}

		if char == '\'' || char == '"' {
			quote = char
			start = i + 1
		}
	}

	if quote != 0 {
		spans = append(spans, stringLiteralSpan{start: start, end: len(expression), quote: quote})
	}

	return spans
}

func stringLiteralForSpan(spans []stringLiteralSpan, start, end int) (stringLiteralSpan, bool) {
	for _, span := range spans {
		if start >= span.start && end <= span.end {
			return span, true
		}
	}

	return stringLiteralSpan{}, false
}
