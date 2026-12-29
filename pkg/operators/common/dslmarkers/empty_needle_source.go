package dslmarkers

import "strings"

// dropEmptySource returns the source expression with the arguments that
// dropEmptyNeedles removes from the resolved one, so a source literal stays
// paired with its resolved literal. A call that keeps nothing to drop, or
// nothing to check, comes back as written.
func dropEmptySource(expression, resolved string, emptySpans []textSpan, data map[string]interface{}) string {
	if len(emptySpans) == 0 {
		return expression
	}

	source := expression
	expression = maskResolvableNames(expression, data)
	resolved = maskResolvableNames(resolved, data)

	function, open, close, ok := soleCallParens(expression)
	if !ok || !hasVariadicNeedles(function) {
		return source
	}

	arguments := callArguments(expression, open, close)
	drop := make(map[int]struct{})
	for _, index := range emptyNeedleArgumentIndexes(arguments, resolved, emptySpans) {
		if index > 0 {
			drop[index] = struct{}{}
		}
	}
	if len(drop) == 0 || len(arguments)-len(drop) <= 1 {
		return source
	}

	kept := 0
	var builder strings.Builder
	builder.WriteString(source[:open+1])
	for index, argument := range arguments {
		if _, dropped := drop[index]; dropped {
			continue
		}
		if kept > 0 {
			builder.WriteString(", ")
		}
		builder.WriteString(strings.TrimSpace(source[argument.start:argument.end]))
		kept++
	}
	builder.WriteString(source[close:])

	return builder.String()
}
