package dslmarkers

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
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

// HasMarkers reports whether expression holds a template marker inside a string
// literal, which is what Resolve can replace. A marker anywhere else belongs to
// the expression language and is left alone, and a marker written with escaped
// braces is not a template marker at all.
func HasMarkers(expression string) bool {
	if !strings.Contains(expression, "{{") {
		return false
	}

	stringSpans := findStringLiteralSpans(expression)
	for _, match := range dslStringMarkerRegex.FindAllStringSubmatchIndex(expression, -1) {
		if isEscapedAt(expression, match[0]) {
			continue
		}
		if _, ok := stringLiteralForSpan(stringSpans, match[0], match[1]); ok {
			return true
		}
	}

	// A marker whose helper arguments hold braces is not a match for the plain
	// marker pattern, and Resolve still replaces it, so ask the resolver's
	// question rather than answering false and letting the call run unresolved.
	for _, expr := range expressions.FindExpressions(expression, "{{", "}}", nil) {
		marker := "{{" + expr + "}}"
		for start := 0; ; {
			index := strings.Index(expression[start:], marker)
			if index < 0 {
				break
			}

			index += start
			end := index + len(marker)
			if !isEscapedAt(expression, index) {
				if _, ok := stringLiteralForSpan(stringSpans, index, end); ok {
					return true
				}
			}

			start = end
		}
	}

	return len(markersInLiterals(expression, stringSpans)) > 0
}

// isEscapedAt reports whether the byte at index is escaped by a backslash, so a
// marker written with an escaped opener is left to the expression language
// instead of being read as a template marker.
func isEscapedAt(expression string, index int) bool {
	backslashes := 0
	for i := index - 1; i >= 0 && expression[i] == '\\'; i-- {
		backslashes++
	}

	return backslashes%2 == 1
}

// Resolve replaces the template markers inside the string literals of a DSL
// expression with the values they name, escaped for the literal they sit in, so
// the expression can be compiled again with the values in place.
//
// It reports an error when a marker is not inside a string literal: a marker
// anywhere else in the expression belongs to the expression language, not to the
// template.
func Resolve(expression string, data map[string]interface{}, ctx *dsl.EvalContext) (string, error) {
	resolved, _, err := resolve(expression, data, ctx)
	return resolved, err
}

// ResolveForMatch is Resolve for a matcher expression. It also reports whether
// the expression checks with an empty needle, which happens when a marker that
// rendered to the empty string is the argument of the one call the expression
// makes. An empty needle is true for every response, so the caller must not
// treat it as a check. The arguments of a variadic needle call that rendered
// empty are dropped from the returned expression, so the needles that are still
// there decide the call.
func ResolveForMatch(expression string, data map[string]interface{}, ctx *dsl.EvalContext) (string, bool, error) {
	resolved, emptySpans, err := resolve(expression, data, ctx)
	if err != nil {
		return "", false, err
	}

	rewritten, emptyNeedle := dropEmptyNeedles(expression, resolved, emptySpans, data)

	return rewritten, emptyNeedle, nil
}

// resolve returns the expression with its markers replaced, and the string
// literals that held nothing but markers that all rendered empty.
func resolve(expression string, data map[string]interface{}, ctx *dsl.EvalContext) (string, []textSpan, error) {
	// Resolve only marker spans already present in the compiled DSL source.
	// Values are escaped for the surrounding string literal before recompilation.
	stringSpans := findStringLiteralSpans(expression)
	markers, err := findDSLStringMarkers(expression, data, stringSpans)
	if err != nil {
		return "", nil, err
	}

	if len(markers) == 0 {
		return "", nil, fmt.Errorf("unresolved DSL placeholders must be inside string literals")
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
			Text:        "{{" + marker.expr + "}}",
			Values:      data,
			EvalContext: ctx,
		})
		if err != nil {
			return "", nil, err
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

	return resolved, emptySpans, nil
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

			if isEscapedAt(expression, index) {
				start = end
				continue
			}

			stringSpan, ok := stringLiteralForSpan(stringSpans, index, end)
			if !ok {
				return nil, fmt.Errorf("unresolved DSL placeholder %q is not inside a string literal", expr)
			}

			got := dslStringMarker{start: index, end: end, expr: UnescapeForLiteral(expr, stringSpan.quote), quote: stringSpan.quote}
			markers = append(markers, got)
			occupiedSpans = append(occupiedSpans, textSpan{start: index, end: end})
			start = end
		}
	}

	for _, match := range dslStringMarkerRegex.FindAllStringSubmatchIndex(expression, -1) {
		if len(match) < 4 || markerWithinSpans(match[0], match[1], occupiedSpans) || isEscapedAt(expression, match[0]) {
			continue
		}

		stringSpan, ok := stringLiteralForSpan(stringSpans, match[0], match[1])
		if !ok {
			return nil, fmt.Errorf("unresolved DSL placeholder %q is not inside a string literal", expression[match[2]:match[3]])
		}

		markers = append(markers, dslStringMarker{
			start: match[0],
			end:   match[1],
			expr:  UnescapeForLiteral(expression[match[2]:match[3]], stringSpan.quote),
			quote: stringSpan.quote,
		})
	}

	// A marker whose text holds braces or the escapes of its literal is not a
	// match for either pattern above, and the expression scan cannot read it raw,
	// so the spans inside the literals are read by brace depth as well.
	for _, marker := range markersInLiterals(expression, stringSpans) {
		if markerWithinSpans(marker.start, marker.end, occupiedSpans) {
			continue
		}

		markers = append(markers, marker)
		occupiedSpans = append(occupiedSpans, textSpan{start: marker.start, end: marker.end})
	}

	// The passes can describe the same text differently, and a marker that
	// overlaps one already accepted would shift the offsets the replacement
	// relies on, so only the first of each overlapping run is kept. A marker
	// that shares a start with a longer reading is the shorter reading of the
	// same marker, so the longer one is kept.
	sort.Slice(markers, func(i, j int) bool {
		if markers[i].start != markers[j].start {
			return markers[i].start < markers[j].start
		}
		return markers[i].end > markers[j].end
	})
	nonOverlapping := markers[:0]
	for _, marker := range markers {
		if len(nonOverlapping) > 0 {
			last := nonOverlapping[len(nonOverlapping)-1]
			if marker.start < last.end {
				continue
			}
		}

		nonOverlapping = append(nonOverlapping, marker)
	}

	return nonOverlapping, nil
}

// markersInLiterals finds the markers inside the string literals by brace depth.
// A marker that holds braces, or the escaped quotes of the literal around it, is
// not readable by the expression scan, and its span still has to be replaced.
func markersInLiterals(expression string, stringSpans []stringLiteralSpan) []dslStringMarker {
	var markers []dslStringMarker

	for _, span := range stringSpans {
		for index := span.start; index+1 < span.end; index++ {
			if expression[index] != '{' || expression[index+1] != '{' || isEscapedAt(expression, index) {
				continue
			}

			end := markerEndIn(expression, index, span.end, span.quote)
			if end < 0 {
				continue
			}

			// An opening pair escaped inside the span is not a marker of this
			// template. The renderer would substitute the name it encloses and
			// the literal the author wrote would stop matching, so the span is
			// left to the expression language. An escaped pair inside one of the
			// helper's quoted arguments is a literal the helper reads, not text
			// the expression owns, so the marker still resolves.
			if escapedOpenerOutsideLiteral(UnescapeForLiteral(expression[index+2:end-2], span.quote)) {
				continue
			}

			markers = append(markers, dslStringMarker{
				start: index,
				end:   end,
				expr:  UnescapeForLiteral(expression[index+2:end-2], span.quote),
				quote: span.quote,
			})
			index = end - 1
		}
	}

	return markers
}

// markerEndIn returns the offset just past the marker that opens at start,
// counting nested braces and stopping at the end of the literal. A closing or
// opening pair inside a quoted helper argument belongs to that argument, not to
// the marker, so quotes are followed after the literal's escapes are undone.
func markerEndIn(expression string, start, limit int, quote byte) int {
	decoded, rawEnds := unescapeLiteralWithOffsets(expression[start:limit], quote)
	depth := 0
	var innerQuote byte
	escaped := false
	for index := 0; index < len(decoded); index++ {
		char := decoded[index]
		if escaped {
			escaped = false
			continue
		}
		if innerQuote != 0 {
			switch char {
			case '\\':
				escaped = true
			case innerQuote:
				innerQuote = 0
			}
			continue
		}
		if char == '"' || char == '\'' {
			innerQuote = char
			continue
		}
		switch {
		case index+1 < len(decoded) && char == '{' && decoded[index+1] == '{':
			depth++
			index++
		case index+1 < len(decoded) && char == '}' && decoded[index+1] == '}':
			depth--
			if depth == 0 {
				return start + rawEnds[index+2]
			}
			index++
		}
	}

	return -1
}

// unescapeLiteralWithOffsets decodes a literal's escapes the way
// unescapeForLiteral does and returns, for each decoded prefix length, the
// number of raw bytes it came from.
func unescapeLiteralWithOffsets(raw string, quote byte) (string, []int) {
	if quote == 0 {
		ends := make([]int, len(raw)+1)
		for index := range ends {
			ends[index] = index
		}
		return raw, ends
	}

	type decodedByte struct {
		value  byte
		rawEnd int
	}

	first := make([]decodedByte, 0, len(raw))
	for index := 0; index < len(raw); {
		if raw[index] == '\\' && index+1 < len(raw) && raw[index+1] == '\\' {
			first = append(first, decodedByte{'\\', index + 2})
			index += 2
			continue
		}
		first = append(first, decodedByte{raw[index], index + 1})
		index++
	}

	decoded := make([]byte, 0, len(first))
	ends := make([]int, 1, len(first)+1)
	for index := 0; index < len(first); {
		if first[index].value == '\\' && index+1 < len(first) && first[index+1].value == quote {
			decoded = append(decoded, quote)
			ends = append(ends, first[index+1].rawEnd)
			index += 2
			continue
		}
		decoded = append(decoded, first[index].value)
		ends = append(ends, first[index].rawEnd)
		index++
	}

	return string(decoded), ends
}

// UnescapeForLiteral undoes the escapes the marker source carries for the string
// literal it sits in, so a marker inside a double-quoted literal renders the
// helper expression it names rather than one holding literal backslashes. A caller
// that scans a quoted part's source text for markers uses this first, so the text
// it scans is the expression the resolver reads. With no quote it changes nothing.
func UnescapeForLiteral(expr string, quote byte) string {
	if quote == 0 {
		return expr
	}

	unescaped := strings.ReplaceAll(expr, "\\\\", "\\")
	unescaped = strings.ReplaceAll(unescaped, "\\"+string(quote), string(quote))

	return unescaped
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

// escapedOpenerOutsideLiteral reports whether the expression holds an opening
// pair escaped outside its quoted arguments. A pair inside one of them is an
// argument value the helper reads as text; outside them it is text the
// expression language owns.
func escapedOpenerOutsideLiteral(expression string) bool {
	var quote byte
	for index := 0; index < len(expression); index++ {
		char := expression[index]
		if char == '\\' && index+1 < len(expression) {
			if quote == 0 && expression[index+1] == '{' && index+2 < len(expression) && expression[index+2] == '{' {
				return true
			}
			index++
			continue
		}
		if quote == 0 {
			if char == '"' || char == '\'' {
				quote = char
			}
			continue
		}
		if char == quote {
			quote = 0
		}
	}

	return false
}

// StringLiteralSpan is one quoted part of an expression: the offsets of its text,
// without the quotes, and the byte that quotes it.
type StringLiteralSpan struct {
	Start int
	End   int
	Quote byte
}

// StringLiteralSpans returns the quoted parts of an expression, in order. A caller
// that needs the quoting rule without the marker resolution uses this instead of
// carrying its own scanner, so the rule lives in one place. The quote byte comes
// with each part because a caller that reads the part's source text decodes its
// escapes first, and which escapes exist depends on the quote.
func StringLiteralSpans(expression string) []StringLiteralSpan {
	var spans []StringLiteralSpan
	for _, span := range findStringLiteralSpans(expression) {
		spans = append(spans, StringLiteralSpan{Start: span.start, End: span.end, Quote: span.quote})
	}
	return spans
}
