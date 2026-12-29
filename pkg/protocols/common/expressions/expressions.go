package expressions

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/projectdiscovery/govaluate"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// Eval compiles the given expression and evaluate it with the given values preserving the return type
func Eval(expression string, values map[string]interface{}) (interface{}, error) {
	if err := CheckExpressionLimits(expression); err != nil {
		return nil, err
	}

	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(expression, dsl.HelperFunctions)
	if err != nil {
		return nil, err
	}
	return compiled.Evaluate(values)
}

// Evaluate checks if the match contains a dynamic variable, for each
// found one we will check if it's an expression and can
// be compiled, it will be evaluated and the results will be returned.
//
// The provided keys from finalValues will be used as variable names
// for substitution inside the expression.
func Evaluate(data string, base map[string]interface{}) (string, error) {
	return evaluate(data, base, nil)
}

// EvaluateByte checks if the match contains a dynamic variable, for each
// found one we will check if it's an expression and can
// be compiled, it will be evaluated and the results will be returned.
//
// The provided keys from finalValues will be used as variable names
// for substitution inside the expression.
func EvaluateByte(data []byte, base map[string]interface{}) ([]byte, error) {
	finalData, err := evaluate(string(data), base, nil)
	return []byte(finalData), err
}

// EvaluateWithOptions renders expressions using the current scan's network
// policy and template file sandbox carried by ctx.
func EvaluateWithOptions(data string, base map[string]interface{}, ctx *dsl.EvalContext) (string, error) {
	return evaluate(data, base, ctx)
}

// evaluate renders data, the template text, with base, the data values.
//
// Expressions are located in data before anything is substituted, and each
// result is written at its expression's position. The text between
// expressions only has its placeholders replaced. Nothing that evaluate
// writes is scanned again, so a value or a helper result that looks like an
// expression stays literal and never takes another expression's result. On
// error, data is returned unchanged.
//
// Expressions can be simple (base keys) or complex (helper functions and base
// keys). Literals such as {{2+2}} are not expressions.
func evaluate(data string, base map[string]interface{}, ctx *dsl.EvalContext) (string, error) {
	spans, err := findExpressionSpans(data, marker.ParenthesisOpen, marker.ParenthesisClose, base)
	if err != nil {
		return data, err
	}
	if len(spans) == 0 {
		return replacer.Replace(data, base), nil
	}

	var (
		builder strings.Builder
		last    int
	)

	builder.Grow(len(data))

	for _, span := range spans {
		result, err := evaluateExpression(span.expression, base, ctx)
		if err != nil {
			return data, err
		}

		builder.WriteString(replacer.Replace(data[last:span.start], base))
		builder.WriteString(result)

		last = span.end
	}

	builder.WriteString(replacer.Replace(data[last:], base))

	return builder.String(), nil
}

// evaluateExpression compiles and evaluates one template-authored expression,
// the text between its markers, and returns the result as text.
func evaluateExpression(expression string, base map[string]any, ctx *dsl.EvalContext) (string, error) {
	source := replaceStringPlaceholders(expression, base)

	// The shape of the expression is checked before anything parses it: one that
	// nests past the planner's limit would take the scan down with it. The
	// expression is left out of the error, because it is the text that broke the
	// limit and quoting it would put the whole source in the log line.
	if err := CheckExpressionLimits(expression); err != nil {
		return "", err
	}

	// A source that differs from the expression carries inlined values, which
	// change per request; parse it without caching.
	var (
		compiled *govaluate.EvaluableExpression
		err      error
	)
	if source == expression {
		compiled, err = compileExpression(source)
	} else {
		compiled, err = govaluate.NewEvaluableExpressionWithFunctions(source, dsl.HelperFunctions)
	}
	if err != nil {
		return "", fmt.Errorf("failed to compile expression %q: %w", expression, err)
	}

	result, err := dsl.EvalWithContext(compiled, base, ctx)
	if err != nil {
		return "", fmt.Errorf("failed to evaluate expression %q: %w", expression, err)
	}

	// Preserve unresolved markers only when a helper call would otherwise
	// hide them from downstream validation. Plain expressions such as
	// comparisons should evaluate normally.
	if markers := unresolvedVarMarkers(compiled.Vars(), base); markers != "" {
		usesFunctions := slices.ContainsFunc(compiled.Tokens(), func(token govaluate.ExpressionToken) bool {
			return token.Kind == govaluate.FUNCTION
		})
		if usesFunctions && ContainsUnresolvedVariables(fmt.Sprint(result)) == nil {
			return markers, nil
		}
	}

	return types.ToString(result), nil
}

func replaceStringPlaceholders(expression string, base map[string]interface{}) string {
	if len(base) == 0 || (!strings.Contains(expression, marker.ParenthesisOpen) && !strings.Contains(expression, marker.General)) {
		return expression
	}

	var builder strings.Builder
	last := 0
	walkStringPlaceholders(expression, func(key string, start, end int, quote byte) bool {
		value, ok := base[key]
		if !ok {
			return false
		}
		builder.WriteString(expression[last:start])
		builder.WriteString(EscapeStringValue(types.ToString(value), quote))
		last = end
		return true
	})
	if last == 0 {
		return expression
	}
	builder.WriteString(expression[last:])
	return builder.String()
}

// walkStringPlaceholders scans raw expression literals, keeping escaped
// markers literal. The visitor returns true when it consumes a marker.
func walkStringPlaceholders(expression string, visit func(key string, start, end int, quote byte) bool) {
	var quote byte
	for i := 0; i < len(expression); i++ {
		c := expression[i]
		if quote == 0 {
			if c == '\'' || c == '"' {
				quote = c
			}
			continue
		}
		switch c {
		case '\\':
			i++
			continue
		case quote:
			quote = 0
			continue
		}
		start := i
		for _, markers := range [][2]string{{marker.ParenthesisOpen, marker.ParenthesisClose}, {marker.General, marker.General}} {
			open, close := markers[0], markers[1]
			if !strings.HasPrefix(expression[start:], open) {
				continue
			}
			keyStart := start + len(open)
			if n := strings.Index(expression[keyStart:], close); n >= 0 {
				keyEnd := keyStart + n
				end := keyEnd + len(close)
				if visit(expression[keyStart:keyEnd], start, end, quote) {
					i = end - 1
					break
				}
			}
		}
	}
}

// EscapeStringValue escapes value for insertion into a govaluate string literal
// that is already delimited by quote.
func EscapeStringValue(value string, quote byte) string {
	var builder strings.Builder
	builder.Grow(len(value))

	for i := 0; i < len(value); i++ {
		char := value[i]
		if char == '\\' || char == quote {
			builder.WriteByte('\\')
		}
		builder.WriteByte(char)
	}

	return builder.String()
}

// ErrExpressionTooLong reports a candidate expression that closes past
// maxExpressionLen. The scan refuses to read it, and the refusal is an error
// rather than a skip: an expression left as text sends its markers to the
// target. Templates that write payload helper calls run to tens of kilobytes,
// well inside the bound.
var ErrExpressionTooLong = errors.New("expression exceeds the maximum expression length")

// maxExpressionCandidates bounds how many close markers the scan tries as the
// end of one expression. An open marker with more close markers after it than
// this does not close into an expression the scan can read, and trying every
// later one would make the scan quadratic in the markers of a text.
const maxExpressionCandidates = 512

// maxExpressionLen bounds the text of one candidate expression. It is a guard
// against a marker that closes megabytes away, not a limit on what a template may
// write: payload helper calls run to tens of kilobytes, such as a 27 KB
// hex_decode in nuclei-templates, and those have to render.
const maxExpressionLen = 1 << 20

// maxScanCandidates bounds the close markers one scan tries across the whole
// text. A template spends one attempt per marker, and a marker that is an
// expression closes on the first one, so a text that exhausts this is not a
// template: it is a run of markers that never close. Once it is spent the scan
// stops trying, which keeps the work a render takes bounded whatever the text
// holds. The two bounds together allow a render at most this many parses of a
// bounded length, a few milliseconds on a laptop, against the one attempt per
// marker a template uses.
const maxScanCandidates = 8192

// FindExpressions returns the expressions in data, the text between each
// matching OpenMarker and CloseMarker pair, in order.
func FindExpressions(data, OpenMarker, CloseMarker string, base map[string]interface{}) []string {
	// A refused candidate has no expression to report, and this caller has no
	// way to report the refusal itself.
	spans, err := findExpressionSpans(data, OpenMarker, CloseMarker, base)
	if err != nil || len(spans) == 0 {
		return nil
	}

	exps := make([]string, 0, len(spans))
	for _, span := range spans {
		exps = append(exps, span.expression)
	}

	return exps
}

// expressionSpan is one expression in template text: data[start:end] is the
// whole marker and expression is the text between its markers.
type expressionSpan struct {
	start, end int
	expression string
}

// findExpressionSpans finds the expressions in data and where each one sits.
// For each open marker, it takes the nearest close marker outside a literal or a
// bracketed variable name that makes the text between them an expression; a
// candidate that parses as a complete non-expression past such a marker moves the
// scan past it.
//
// A marker whose text is a plain placeholder name is skipped as a whole, because
// the markers after it cannot close an expression that starts here. A candidate
// that names no expression spends the scan's budget, and the scan ends when the
// budget is gone, so the expressions after that point stay unrendered.
func findExpressionSpans(data, openMarker, closeMarker string, base map[string]any) ([]expressionSpan, error) {
	// An empty marker delimits nothing, and searching for it would leave the
	// scan on the same position for ever.
	if openMarker == "" || closeMarker == "" {
		return nil, nil
	}

	var spans []expressionSpan

	// Each step moves past the marker it looked at, so the scan ends with the
	// text. It also ends when the budget of candidates that named no expression
	// is spent: those are the ones that cost, and a template that spends it
	// leaves the expressions after that point unrendered.
	for offset, budget := 0, maxScanCandidates; ; {
		openIndex := strings.Index(data[offset:], openMarker)
		if openIndex < 0 {
			break
		}

		start := offset + openIndex
		inner := start + len(openMarker)
		offset = inner

		closeIndex := stringsutil.IndexAt(data, closeMarker, inner)
		if closeIndex < 0 {
			// No close marker is left in the text, so no later open marker can
			// close either. Reading on would search the same suffix again for
			// every one of them.
			break
		}

		name := data[inner:closeIndex]
		if _, known := base[name]; known || isPlaceholderName(name) {
			offset = closeIndex + len(closeMarker)
			continue
		}

		if budget <= 0 {
			break
		}

		// Try only unquoted closers. A malformed or overlong marker still
		// spends budget even if no unquoted closer was found.
		startBudget := budget
		accepted := false
		limit := inner + min(len(data)-inner, maxExpressionLen+len(closeMarker))
		for search, candidates := inner, 0; candidates < maxExpressionCandidates && budget > 0; candidates++ {
			closeAt := unquotedCloser(data[:limit], closeMarker, search)
			if closeAt < 0 {
				// The window ended before the closer did. A candidate that
				// closes past it is a real expression the scan will not read,
				// and a render that left it as text would send its markers to
				// the target, so the refusal is reported instead of skipped.
				if limit < len(data) && unquotedCloser(data, closeMarker, search) >= 0 {
					return spans, ErrExpressionTooLong
				}

				break
			}
			search = closeAt + len(closeMarker)
			expression := data[inner:closeAt]
			isExpr, parsed := classifyExpression(expression, base)
			if isExpr {
				spans = append(spans, expressionSpan{start: start, end: search, expression: expression})
				offset = search
				accepted = true
				break
			}
			if parsed && (closeMarker == marker.ParenthesisClose || closeMarker == marker.General) {
				// Extending a complete non-expression past an unquoted marker
				// would put that marker into the expression source.
				offset = search
				accepted = true
				break
			}
			if !parsed {
				budget--
			}
		}
		if !accepted && budget == startBudget {
			budget--
		}
	}

	return spans, nil
}

// unquotedCloser starts outside a literal or bracketed variable name.
func unquotedCloser(data, marker string, start int) int {
	var delimiter byte
	for i := start; i < len(data); i++ {
		c := data[i]
		if c == '\\' {
			i++
			continue
		}
		if delimiter != 0 {
			if c == delimiter {
				delimiter = 0
			}
			continue
		}
		if strings.HasPrefix(data[i:], marker) {
			return i
		}
		switch c {
		case '\'', '"':
			delimiter = c
		case '[':
			delimiter = ']'
		}
	}
	return -1
}

// isPlaceholderName reports whether name is a plain placeholder name, made of
// letters, digits and underscores, such as hostname or rand_int.
//
// A helper name is not a placeholder name: a marker holding only a helper name
// is a bad expression, and it keeps being reported as one.
func isPlaceholderName(name string) bool {
	if name == "" {
		return false
	}

	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}

		return false
	}

	_, isHelper := dsl.HelperFunctions[name]

	return !isHelper
}

// isExpression reports whether data, the text of one marker, is an expression:
// it reads a value the render was given, or it calls a helper. A literal such
// as 2+2 is not an expression.
func isExpression(data string, base map[string]interface{}) bool {
	isExpr, _ := classifyExpression(data, base)
	return isExpr
}

func classifyExpression(data string, base map[string]interface{}) (isExpr, parsed bool) {
	if _, ok := base[data]; ok {
		return false, true
	}

	compiled, err := compileExpression(data)
	if err != nil {
		// A marker that holds only a helper name is a bad expression, not a
		// literal: it reaches evaluation so the error is reported, and an exact
		// base key above still wins.
		if _, isHelper := dsl.HelperFunctions[data]; isHelper {
			return true, true
		}
		return false, false
	}
	usesFunctions := slices.ContainsFunc(compiled.Tokens(), func(token govaluate.ExpressionToken) bool {
		return token.Kind == govaluate.FUNCTION
	})
	if usesFunctions || !parsesWithoutFunctions(data) {
		return true, true
	}
	for _, name := range compiled.Vars() {
		if _, ok := base[name]; ok {
			return true, true
		}
	}
	// An accessor is not a variable: it is named by the root it reads from, and
	// the render resolves the rest of the path from that value, so obj.Field is
	// an expression when obj is one of the values the render was given.
	for _, root := range accessorRoots(compiled) {
		if _, ok := base[root]; ok {
			return true, true
		}
	}
	// A helper-free expression such as 'http://' + '{{hostname}}' reads the
	// value through a quoted placeholder even though govaluate sees only a
	// literal. A placeholder whose key is given is therefore an expression.
	if hasQuotedPlaceholder(data, base) {
		return true, true
	}
	return false, true
}

// hasQuotedPlaceholder reports whether expression holds a quoted placeholder
// whose key is in base, the syntax replaceStringPlaceholders resolves.
func hasQuotedPlaceholder(expression string, base map[string]interface{}) bool {
	found := false
	walkStringPlaceholders(expression, func(key string, start, end int, quote byte) bool {
		if _, ok := base[key]; ok {
			found = true
			return true
		}
		return false
	})
	return found
}

// unresolvedVarMarkers returns concatenated {{...}} markers found in the
// string values of the given variable names. Returns "" if none.
func unresolvedVarMarkers(vars []string, base map[string]any) string {
	seen := make(map[string]struct{})
	var markers []string
	for _, varName := range vars {
		val, ok := base[varName]
		if !ok {
			continue
		}
		valStr, ok := val.(string)
		if !ok {
			continue
		}
		for _, match := range findVariableMatches(valStr) {
			if len(match) < 2 {
				continue
			}
			if !hasUnresolvedNestedMarker(match[1]) && (isNumericalExpression(match[1]) || hasLiteralsOnly(match[1])) {
				continue
			}
			full := marker.ParenthesisOpen + match[1] + marker.ParenthesisClose
			if _, exists := seen[full]; !exists {
				seen[full] = struct{}{}
				markers = append(markers, full)
			}
		}
	}
	return strings.Join(markers, "")
}
