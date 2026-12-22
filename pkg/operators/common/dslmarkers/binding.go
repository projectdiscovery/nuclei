package dslmarkers

import (
	"fmt"
	"maps"
	"strings"

	"github.com/projectdiscovery/govaluate"
)

// BindTimeLiterals replaces string literals that the expression language would
// read as TIME constants with parameters holding their contents as strings. A
// resolved marker value is a string, so a date-shaped value in a compound
// expression has to stay one instead of coming back as Unix seconds. Only
// literals that held a marker in the source expression are bound, so a static
// date literal keeps the TIME type the expression language gave it.
func BindTimeLiterals(source, expression string, data map[string]interface{}, sourceParameters []string) (string, map[string]interface{}) {
	var rewritten strings.Builder
	values := data
	last := 0
	nextParameter := 0
	literalIndex := 0
	markedLiterals := markedStringLiterals(source)
	var usedNames map[string]struct{}

	// The longest time format govaluate parses is 35 characters, plus the two
	// quotes around the literal. Longer literals cannot be TIME constants and
	// do not need to be compiled to find that out.
	const maxTimeLiteralLen = 37

	for i := 0; i < len(expression); {
		quote := expression[i]
		if quote != '\'' && quote != '"' {
			i++
			continue
		}

		start := i
		i++
		closed := false
		for i < len(expression) {
			if expression[i] == '\\' && i+1 < len(expression) {
				i += 2
				continue
			}
			if expression[i] == quote {
				i++
				closed = true
				break
			}
			i++
		}
		if !closed {
			break
		}

		literal := expression[start:i]
		marked := literalIndex < len(markedLiterals) && markedLiterals[literalIndex]
		literalIndex++
		if !marked {
			continue
		}
		// An escape takes two bytes for one, so a literal longer than twice the
		// limit cannot decode to text a TIME constant holds, and is skipped
		// without copying it.
		if len(literal) > 2*maxTimeLiteralLen {
			continue
		}

		literalText, ok := SingleLiteral(literal)
		if !ok {
			continue
		}
		// The limit and the shape are read from the decoded text: an escaped
		// literal can be nearly twice as long as the date it decodes to, and an
		// escape can hide the '-' that makes it a date at all.
		if len(literalText) > maxTimeLiteralLen {
			continue
		}
		if !strings.ContainsAny(literalText, "-:") {
			continue
		}

		parsed, err := govaluate.NewEvaluableExpression(literal)
		if err != nil {
			continue
		}
		result, err := parsed.Evaluate(nil)
		if err != nil {
			continue
		}
		if _, isTime := result.(float64); !isTime {
			continue
		}
		// date_time reads its optional second argument as a Unix time value,
		// which the expression language gives a date literal directly. Binding it
		// as a text parameter would turn the date into a string it cannot parse.
		if isDateTimeTimeArgument(expression, start) {
			continue
		}

		if usedNames == nil {
			usedNames = resolvedStringParameterNames(expression)
			// The expression language decodes an escaped bracketed parameter, so
			// a name that only appears escaped in the source is still one of the
			// expression's parameters and cannot be reused for a binding.
			for _, name := range sourceParameters {
				usedNames[name] = struct{}{}
			}
		}

		name := ""
		for {
			name = fmt.Sprintf("%s%d", resolvedStringParameterPrefix, nextParameter)
			nextParameter++
			if _, exists := values[name]; exists {
				continue
			}
			if _, exists := usedNames[name]; exists {
				continue
			}
			break
		}

		if values == nil {
			values = make(map[string]interface{})
		} else if rewritten.Len() == 0 {
			values = maps.Clone(values)
		}
		values[name] = literalText

		if rewritten.Len() == 0 {
			rewritten.Grow(len(expression))
		}
		rewritten.WriteString(expression[last:start])
		// A binding next to another token would be read as part of it: the name in
		// '{{name}}'in (name, 'other') joins with "in" and the parser then asks for
		// a function nobody defined. A space keeps the two apart.
		if start > 0 && isParameterNameByte(expression[start-1]) {
			rewritten.WriteString(" ")
		}
		// The binding is written as a bracketed parameter: a helper function that
		// happens to share the generated name would otherwise take its place when
		// the expression is compiled again.
		rewritten.WriteString("[")
		rewritten.WriteString(name)
		rewritten.WriteString("]")
		if i < len(expression) && isParameterNameByte(expression[i]) {
			rewritten.WriteString(" ")
		}
		last = i
	}

	if rewritten.Len() == 0 {
		return expression, data
	}

	rewritten.WriteString(expression[last:])
	return rewritten.String(), values
}

const resolvedStringParameterPrefix = "nucleiResolvedString"

// isParameterNameByte reports whether b can continue a parameter name, so a
// binding written next to it would be read as one longer name.
func isParameterNameByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// isDateTimeTimeArgument reports whether the literal starting at literalStart
// is the optional second argument of a date_time call.
func isDateTimeTimeArgument(expression string, literalStart int) bool {
	type callFrame struct {
		name string
		arg  int
	}

	var stack []callFrame
	for index := 0; index < literalStart; {
		char := expression[index]
		if char == '\'' || char == '"' {
			index++
			for index < literalStart {
				if expression[index] == '\\' && index+1 < literalStart {
					index += 2
					continue
				}
				if expression[index] == char {
					index++
					break
				}
				index++
			}
			continue
		}

		switch char {
		case '(':
			nameEnd := index - 1
			for nameEnd >= 0 && (expression[nameEnd] == ' ' || expression[nameEnd] == '\t' || expression[nameEnd] == '\n' || expression[nameEnd] == '\r') {
				nameEnd--
			}
			nameStart := nameEnd + 1
			for nameEnd >= 0 && isParameterNameByte(expression[nameEnd]) {
				nameEnd--
			}
			stack = append(stack, callFrame{name: expression[nameEnd+1 : nameStart]})
		case ',':
			if len(stack) > 0 {
				stack[len(stack)-1].arg++
			}
		case ')':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
		index++
	}

	for index := len(stack) - 1; index >= 0; index-- {
		if stack[index].name == "" {
			continue
		}

		return stack[index].arg == 1 && normalizeFunctionName(stack[index].name) == "datetime"
	}

	return false
}

// markedStringLiterals reports for each string literal in the source
// expression whether it held a template marker.
func markedStringLiterals(expression string) []bool {
	var marked []bool

	for i := 0; i < len(expression); {
		quote := expression[i]
		if quote != '\'' && quote != '"' {
			i++
			continue
		}

		start := i
		i++
		closed := false
		for i < len(expression) {
			if expression[i] == '\\' && i+1 < len(expression) {
				i += 2
				continue
			}
			if expression[i] == quote {
				i++
				closed = true
				break
			}
			i++
		}
		if !closed {
			break
		}

		marked = append(marked, strings.Contains(expression[start:i], "{{"))
	}

	return marked
}

// resolvedStringParameterNames returns the parameter names already present in
// the expression that share the resolved string prefix, so the name search is
// one pass over the expression instead of one full scan per candidate.
func resolvedStringParameterNames(expression string) map[string]struct{} {
	names := make(map[string]struct{})
	for start := 0; start < len(expression); {
		index := strings.Index(expression[start:], resolvedStringParameterPrefix)
		if index < 0 {
			break
		}

		index += start
		end := index + len(resolvedStringParameterPrefix)
		for end < len(expression) && expression[end] >= '0' && expression[end] <= '9' {
			end++
		}
		if end > index+len(resolvedStringParameterPrefix) {
			names[expression[index:end]] = struct{}{}
		}
		start = end
	}

	return names
}
