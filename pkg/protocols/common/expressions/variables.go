package expressions

import (
	"errors"
	"regexp"
	"strings"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
)

var numericalExpressionRegex = regexp.MustCompile(`^[0-9+\-/\W]+$`)

// brace reports whether data[i:] starts an opening or closing brace unit and
// returns its length: a raw brace or a URL-encoded one (%7B/%7b, %7D/%7d).
func brace(data string, i int, open bool) (n int, encoded bool) {
	if i >= len(data) {
		return 0, false
	}
	raw, lo, up := byte('}'), byte('d'), byte('D')
	if open {
		raw, lo, up = '{', 'b', 'B'
	}
	if data[i] == raw {
		return 1, false
	}
	if i+2 < len(data) && data[i] == '%' && data[i+1] == '7' && (data[i+2] == lo || data[i+2] == up) {
		return 3, true
	}
	return 0, false
}

// closer reports the length of a closing pair (two raw or encoded braces) at
// data[i:], whether either brace is encoded, and whether the pair mixes the two.
func closer(data string, i int) (n int, encoded, mixed bool) {
	a, ea := brace(data, i, false)
	if a == 0 {
		return 0, false, false
	}
	b, eb := brace(data, i+a, false)
	if b == 0 {
		return 0, false, false
	}
	return a + b, ea || eb, ea != eb
}

// scanMemo remembers the scan states (position and open quote) that are known
// to lead to no closing pair, per scanning mode. A scan is deterministic from
// such a state, so a later scan that reaches one can stop at once; this keeps a
// run of unmatched openers linear instead of rescanning the same suffix.
//
// Only the states a scan actually visits are stored, so the memory a scan uses
// follows the length of the text it reads, not the length of data.
type scanMemo struct {
	failed [4]map[int]struct{}
}

func (m *scanMemo) table(quoteAware, rawOpen bool) map[int]struct{} {
	k := 0
	if quoteAware {
		k |= 2
	}
	if rawOpen {
		k |= 1
	}
	if m.failed[k] == nil {
		m.failed[k] = make(map[int]struct{})
	}
	return m.failed[k]
}

func quoteSlot(quote byte) int {
	switch quote {
	case '"':
		return 1
	case '\'':
		return 2
	}
	return 0
}

// scanMarker reads one marker whose name starts at data[start:]. The name ends at
// the first closing pair. With quoteAware, an encoded closer inside a quoted
// string belongs to the expression (md5("%7d%7d")); a raw }} always ends it, and
// a backslash inside a quoted string escapes the next character, so an escaped
// quote does not end the string. A lone raw } cannot be part of a name. It
// returns the name and the index after the closing pair.
func scanMarker(data string, start int, quoteAware, rawOpen bool, memo *scanMemo) (name string, end int, ok bool) {
	var quote byte
	failed := memo.table(quoteAware, rawOpen)
	var path []int
	fail := func() (string, int, bool) {
		for _, k := range path {
			failed[k] = struct{}{}
		}
		return "", 0, false
	}
	for i := start; i < len(data); {
		// The first position ignores a closing pair, so only later states are
		// comparable between scans that start at different places.
		if i > start {
			k := 3*i + quoteSlot(quote)
			if _, seen := failed[k]; seen {
				return fail()
			}
			path = append(path, k)
		}
		// A marker opened with two raw braces closes on }} or on two encoded
		// braces, not on a mix of both.
		if n, enc, mixed := closer(data, i); n > 0 && i > start && (quote == 0 || !enc) && (!rawOpen || !mixed) {
			return data[start:i], i + n, true
		}
		c := data[i]
		switch {
		case quoteAware && quote != 0 && c == '\\' && i+1 < len(data):
			i += 2
			continue
		case c == '}':
			return fail()
		case quoteAware && quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quoteAware && c == quote:
			quote = 0
		}
		i++
	}
	return fail()
}

// findVariableMatches returns, for every {{name}} marker (raw, URL-encoded or
// mixed), the matched text and the name, like FindAllStringSubmatch did. Markers
// are matched one at a time, so a marker never swallows the next one, and the
// trailing quotes and brackets after a marker belong to its match.
func findVariableMatches(data string) [][]string {
	// An opening marker starts with two raw braces or includes a %7 escape.
	// The latter also covers markers that mix raw and encoded braces.
	if !strings.Contains(data, "{{") && !strings.Contains(data, "%7") {
		return nil
	}
	var matches [][]string
	var memo scanMemo
	for i := 0; i < len(data); {
		a, ea := brace(data, i, true)
		b, eb := 0, false
		if a > 0 {
			b, eb = brace(data, i+a, true)
		}
		rawOpen := !ea && !eb
		if a == 0 || b == 0 {
			i++
			continue
		}
		nameStart := i + a + b
		// Strictest reading first; a marker that does not close that way falls
		// back to a looser one (any closing pair, quotes ignored).
		var name string
		var end int
		var ok bool
		for _, attempt := range [][2]bool{{true, rawOpen}, {false, rawOpen}, {true, false}, {false, false}} {
			if name, end, ok = scanMarker(data, nameStart, attempt[0], attempt[1], &memo); ok {
				break
			}
		}
		if !ok {
			i++
			continue
		}
		for end < len(data) && strings.IndexByte(`"')}`, data[end]) >= 0 {
			end++
		}
		matches = append(matches, []string{data[i:end], name})
		i = end
	}
	return matches
}

// ContainsUnresolvedVariables returns an error with variable names if the passed
// input contains unresolved {{<pattern-here>}} variables.
func ContainsUnresolvedVariables(items ...string) error {
	for _, data := range items {
		matches := findVariableMatches(data)
		if len(matches) == 0 {
			continue
		}
		var unresolvedVariables []string
		for _, match := range matches {
			if len(match) < 2 {
				continue
			}
			// Skip if the match is an expression
			if numericalExpressionRegex.MatchString(match[1]) {
				continue
			}
			// or if it contains only literals (can be solved from expression engine)
			if hasLiteralsOnly(match[1]) {
				continue
			}
			unresolvedVariables = append(unresolvedVariables, match[1])
		}
		if len(unresolvedVariables) > 0 {
			return errors.New("unresolved variables found: " + strings.Join(unresolvedVariables, ","))
		}
	}

	return nil
}

// ContainsVariablesWithNames returns an error with variable names if the passed
// input contains unresolved {{<pattern-here>}} variables within the provided list
func ContainsVariablesWithNames(names map[string]interface{}, items ...string) error {
	for _, data := range items {
		matches := findVariableMatches(data)
		if len(matches) == 0 {
			continue
		}
		var unresolvedVariables []string
		for _, match := range matches {
			if len(match) < 2 {
				continue
			}
			matchName := match[1]
			// Skip if the match is an expression
			if numericalExpressionRegex.MatchString(matchName) {
				continue
			}
			// or if it contains only literals (can be solved from expression engine)
			if hasLiteralsOnly(match[1]) {
				continue
			}
			if _, ok := names[matchName]; !ok {
				unresolvedVariables = append(unresolvedVariables, matchName)
			}
		}
		if len(unresolvedVariables) > 0 {
			return errors.New("unresolved variables with values found: " + strings.Join(unresolvedVariables, ","))
		}
	}

	return nil
}

// ContainsVariablesWithIgnoreList returns an error with variable names if the passed
// input contains unresolved {{<pattern-here>}} other than the ones listed in the ignore list
func ContainsVariablesWithIgnoreList(skipNames map[string]interface{}, items ...string) error {
	var unresolvedVariables []string
	for _, data := range items {
		matches := findVariableMatches(data)
		if len(matches) == 0 {
			continue
		}
		for _, match := range matches {
			if len(match) < 2 {
				continue
			}
			matchName := match[1]
			// Skip if the match is an expression
			if numericalExpressionRegex.MatchString(matchName) {
				continue
			}
			// or if it contains only literals (can be solved from expression engine)
			if hasLiteralsOnly(match[1]) {
				continue
			}
			if _, ok := skipNames[matchName]; ok {
				continue
			}
			unresolvedVariables = append(unresolvedVariables, matchName)
		}
	}

	if len(unresolvedVariables) > 0 {
		return errors.New("unresolved variables with values found: " + strings.Join(unresolvedVariables, ","))
	}

	return nil
}

// ReferencesVariables reports whether data contains a {{...}} marker that
// refers to a variable in names, either alone or inside an expression. It
// parses the marker but does not evaluate it.
func ReferencesVariables(data string, names map[string]interface{}) bool {
	for _, match := range findVariableMatches(data) {
		expr, err := govaluate.NewEvaluableExpressionWithFunctions(match[1], dsl.HelperFunctions)
		if err != nil {
			continue
		}

		for _, name := range expr.Vars() {
			if _, ok := names[name]; ok {
				return true
			}
		}
	}

	return false
}

func hasLiteralsOnly(data string) bool {
	expr, err := govaluate.NewEvaluableExpressionWithFunctions(data, dsl.HelperFunctions)
	if err != nil {
		return false
	}

	if expr == nil {
		return true
	}

	return len(expr.Vars()) == 0
}
