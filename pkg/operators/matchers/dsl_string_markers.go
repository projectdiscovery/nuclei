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
	var emptySpans []textSpan
	for _, marker := range markers {
		result, err := render.Render(render.Input{
			Text:    "{{" + marker.expr + "}}",
			Values:  data,
			Options: options,
		})
		if err != nil {
			return "", false, err
		}

		// A literal that is nothing but this marker renders to nothing when the
		// value is empty, which leaves an empty needle behind. A literal with text
		// of its own keeps that text as the needle, so it is still a real check.
		if result.Text == "" {
			if span, ok := stringLiteralForSpan(stringSpans, marker.start, marker.end); ok && span.start == marker.start && span.end == marker.end {
				emptySpans = append(emptySpans, textSpan{start: marker.start, end: marker.end})
			}
		}

		replacement := expressions.EscapeStringValue(result.Text, marker.quote)
		resolved = resolved[:marker.start] + replacement + resolved[marker.end:]
	}

	return resolved, checksWithEmptyNeedle(expression, emptySpans), nil
}

// checksWithEmptyNeedle reports whether the expression does its check with one of
// the empty literals. Only a call that is the whole expression, under at most one
// leading "!", checks with its arguments: there an empty needle makes the call
// true for every response. Everywhere else the empty value is a value like any
// other, so '{{empty}}' == ” is an intentional empty-value comparison and the
// other terms of a compound expression still decide the match.
func checksWithEmptyNeedle(expression string, emptySpans []textSpan) bool {
	if len(emptySpans) == 0 {
		return false
	}

	open, close, ok := soleCallParens(expression)
	if !ok {
		return false
	}

	for _, span := range emptySpans {
		if span.start > open && span.end < close {
			return true
		}
	}

	return false
}

// soleCallParens returns the offsets of the parentheses of the one call the
// expression makes, when the expression is that call under at most one leading
// "!".
func soleCallParens(expression string) (int, int, bool) {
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

	name := start
	for name < len(expression) && isIdentifierByte(expression[name]) {
		name++
	}
	if name == start {
		return 0, 0, false
	}
	for name < len(expression) && isSpaceByte(expression[name]) {
		name++
	}
	if name >= len(expression) || expression[name] != '(' {
		return 0, 0, false
	}

	depth := 0
	var quote byte
	for index := name; index < len(expression); index++ {
		char := expression[index]
		switch {
		case quote != 0:
			if char == '\\' {
				index++
			} else if char == quote {
				quote = 0
			}
		case char == '\'' || char == '"':
			quote = char
		case char == '(':
			depth++
		case char == ')':
			depth--
			if depth == 0 {
				closing := 0
				rest := skipSpaces(expression, index+1)
				for rest < len(expression) && expression[rest] == ')' {
					rest = skipSpaces(expression, rest+1)
					closing++
				}
				if rest != len(expression) || closing != wrapping {
					return 0, 0, false
				}
				return name, index, true
			}
		}
	}

	return 0, 0, false
}

// skipSpaces returns the offset of the first byte at or after start that is not
// a space.
func skipSpaces(expression string, start int) int {
	for start < len(expression) && isSpaceByte(expression[start]) {
		start++
	}

	return start
}

// matchingParen returns the offset of the parenthesis that closes the one at
// open, or -1 when it is not closed.
func matchingParen(expression string, open int) int {
	depth := 0
	var quote byte
	for index := open; index < len(expression); index++ {
		char := expression[index]
		switch {
		case quote != 0:
			if char == '\\' {
				index++
			} else if char == quote {
				quote = 0
			}
		case char == '\'' || char == '"':
			quote = char
		case char == '(':
			depth++
		case char == ')':
			depth--
			if depth == 0 {
				return index
			}
		}
	}

	return -1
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
