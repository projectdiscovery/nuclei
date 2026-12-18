package expressions

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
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

// opener reports whether data[i:] starts an opening pair (two raw or encoded
// braces).
func opener(data string, i int) bool {
	a, _ := brace(data, i, true)
	if a == 0 {
		return false
	}
	b, _ := brace(data, i+a, true)
	return b > 0
}

// scanMemo remembers the scan states (position and open quote) that are known
// to lead to no closing pair, per scanning mode. A scan is deterministic from
// such a state, so a later scan that reaches one can stop at once; this keeps a
// run of unmatched openers linear instead of rescanning the same suffix.
//
// A quote-aware state takes five bits (see stateSlot) and a quote-blind one
// takes one. Each mode stores bits only from the first position it scanned up
// to the last one it reached, so the memory follows the text that was read, not
// the length of data.
type scanMemo struct {
	failed [4]stateBits
}

type stateBits struct {
	base int
	bits []uint64
}

func (m *scanMemo) table(start int, quoteAware, rawOpen bool) *stateBits {
	k := 0
	if quoteAware {
		k |= 2
	}
	if rawOpen {
		k |= 1
	}
	if m.failed[k].bits == nil {
		m.failed[k] = stateBits{base: stride(quoteAware) * start, bits: make([]uint64, 1)}
	}
	return &m.failed[k]
}

func (s *stateBits) has(k int) bool {
	r := k - s.base
	return r >= 0 && r>>6 < len(s.bits) && s.bits[r>>6]&(1<<(uint(r)&63)) != 0
}

func (s *stateBits) set(k int) {
	r := k - s.base
	if r>>6 >= len(s.bits) {
		grown := make([]uint64, max(r>>6+1, 2*len(s.bits)))
		copy(grown, s.bits)
		s.bits = grown
	}
	s.bits[r>>6] |= 1 << (uint(r) & 63)
}

func (s *stateBits) clear(k int) {
	if r := k - s.base; r >= 0 && r>>6 < len(s.bits) {
		s.bits[r>>6] &^= 1 << (uint(r) & 63)
	}
}

// stride is the number of states a scan of the given mode has per position. A
// quote-blind scan never opens a quote, so it only has the no-quote state.
func stride(quoteAware bool) int {
	if quoteAware {
		return stateSlots
	}
	return 1
}

// stateSlots is the number of scan states per position: no quote, and each of
// the two quotes without or with a quoted closer already skipped inside it.
const stateSlots = 5

// stateSlot numbers the quote state of a scan at one position. skipped only
// counts while a quote is open.
func stateSlot(quote byte, skipped bool) int {
	var slot int
	switch quote {
	case '"':
		slot = 1
	case '\'':
		slot = 3
	default:
		return 0
	}
	if skipped {
		slot++
	}
	return slot
}

// advance moves a scan past data[i]. It returns the next position, quote and
// skipped flag, and stop when data[i] is a lone raw } that ends the scan with
// no name. skipped is set when the scan steps over an encoded closer inside
// the open quote and is reset when that quote ends.
func advance(data string, i int, quote byte, skipped, quoteAware bool) (next int, nextQuote byte, nextSkipped, stop bool) {
	c := data[i]
	switch {
	case quoteAware && quote != 0 && c == '\\' && i+1 < len(data):
		return i + 2, quote, skipped, false
	case c == '}':
		return i, quote, skipped, true
	case quoteAware && quote == 0 && (c == '"' || c == '\''):
		quote = c
	case quoteAware && c == quote:
		quote, skipped = 0, false
	case quoteAware && quote != 0:
		if n, enc, _ := closer(data, i); n > 0 && enc {
			skipped = true
		}
	}
	return i + 1, quote, skipped, false
}

// scanMarker reads one marker whose name starts at data[start:]. The name ends at
// the first closing pair. With quoteAware, an encoded closer inside a quoted
// string belongs to the expression (md5("%7d%7d")); a raw }} always ends it, and
// a backslash inside a quoted string escapes the next character, so an escaped
// quote does not end the string. A lone raw } cannot be part of a name. It
// returns the name and the index after the closing pair.
//
// Every state the scan visits is marked as failed while it runs. When the scan
// finds a closing pair, the marks of that walk are cleared again.
func scanMarker(data string, start int, quoteAware, rawOpen bool, memo *scanMemo) (name string, end int, ok bool) {
	var quote byte
	var skipped bool
	failed := memo.table(start, quoteAware, rawOpen)
	width := stride(quoteAware)
	for i := start; i < len(data); {
		// The first position ignores a closing pair, so only later states are
		// comparable between scans that start at different places.
		if i > start {
			k := width*i + stateSlot(quote, skipped)
			if failed.has(k) {
				return "", 0, false
			}
			failed.set(k)
		}
		// A marker opened with two raw braces closes on }} or on two encoded
		// braces, not on a mix of both.
		if n, enc, mixed := closer(data, i); n > 0 && i > start && (quote == 0 || !enc) && (!rawOpen || !mixed) {
			var q byte
			var sk bool
			for j := start; ; {
				if j > start {
					failed.clear(width*j + stateSlot(q, sk))
				}
				if j >= i {
					break
				}
				j, q, sk, _ = advance(data, j, q, sk, quoteAware)
			}
			return data[start:i], i + n, true
		}
		// An opening pair inside a quoted string, after the scan has already
		// stepped over an encoded closer in that string, means a quote left open
		// in this marker carried the scan into the next one; the quote-blind
		// attempt reads this marker instead. Without a skipped closer the pair is
		// just text in a string, as in md5("%7b%7b%7d%7d").
		if quoteAware && quote != 0 && skipped && opener(data, i) {
			return "", 0, false
		}
		var stop bool
		i, quote, skipped, stop = advance(data, i, quote, skipped, quoteAware)
		if stop {
			return "", 0, false
		}
	}
	return "", 0, false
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
		// A lone raw } ends every reading above, including one inside a quoted
		// string, so a marker whose argument holds a JSON object stops at that
		// argument's closing brace and no reading is found at all. The renderer
		// reads such a marker to the closing pair whose text parses as an
		// expression, so this scan does too, or the two disagree about which
		// names a value reads.
		if longer, longerEnd, found := scanToParsingCloser(data, nameStart, end, ok); found {
			name, end, ok = longer, longerEnd, true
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

// scanToParsingCloser reads a marker to a later closing pair, the way the
// renderer does, and returns its text when that text parses as an expression.
//
// A raw } ends a scan wherever it sits, so {{sha256('{"a":"b"}')}} has no
// reading that stops on its real closer, and {{concat('{{base}}', x)}} stops at
// the } of the marker it nests. Both are one marker to the renderer: it takes
// the first closing pair whose text is an expression. start is where the
// marker's text begins and search is where the next closing pair is looked for,
// the start of the marker when no reading was found and the end of the short
// reading when one was. A reading that stops early but still parses is only
// replaced when the longer text parses too, so an unbalanced quote keeps the
// short reading and {{a"}}/{{b"}} stays two markers.
func scanToParsingCloser(data string, start, search int, found bool) (string, int, bool) {
	// The reading is only ever cut short by a brace a few bytes in, inside a
	// quoted string, so the search stops after a window of the text: a scan that
	// followed the marker to the end of the input would cost more than the
	// reading it replaces on a long run of unmatched openers.
	limit := start + markerFallbackWindow
	if limit > len(data) {
		limit = len(data)
	}

	if !found {
		search = start
		if !strings.ContainsAny(data[start:limit], `"'`) {
			return "", 0, false
		}
	} else if !strings.ContainsAny(data[start:search], `"'`) {
		return "", 0, false
	}

	for iterations := 0; iterations < markerFallbackAttempts; iterations++ {
		closeAt, width := -1, 0
		for i := search; i < limit; i++ {
			if n, _, _ := closer(data, i); n > 0 {
				closeAt, width = i, n
				break
			}
		}
		if closeAt < 0 {
			return "", 0, false
		}

		// The name is the text before the closing pair, and end is the index
		// after it, as scanMarker returns them.
		if name := data[start:closeAt]; isExpression(name, nil) {
			return name, closeAt + width, true
		}

		search = closeAt + width
	}

	return "", 0, false
}

// markerFallbackWindow is how far past a marker's opening braces the reading of
// a marker cut short by a brace inside a string literal is looked for.
const markerFallbackWindow = 4096

// markerFallbackAttempts bounds how many closing pairs that reading tries, so a
// run of text that never parses costs a fixed amount per marker.
const markerFallbackAttempts = 8

// referencedName is one name a value reads, at the position of the marker that
// reads it.
type referencedName struct {
	pos  int
	name string
}

// ReferencedNames returns the names data reads: the name of every plain
// placeholder, and every variable of every expression marker. Names are
// returned in the order their markers appear, without repeats.
//
// It reads a template value and reports what that value depends on, so a
// caller can work out which values have to be evaluated before it.
func ReferencedNames(data string) []string {
	return ReferencedNamesWithDeclared(data, nil)
}

// ReferencedNamesWithDeclared returns the names data reads when declared holds
// the keys a plain placeholder can name. A marker whose whole text is a
// declared key reads only that key, so the expression tokens of a hyphenated
// key such as {{x-csrf-token}} are not reported as separate reads.
func ReferencedNamesWithDeclared(data string, declared map[string]struct{}) []string {
	reads := braceReferences(data, declared)
	reads = append(reads, sectionReferences(data)...)
	slices.SortStableFunc(reads, func(a, b referencedName) int { return a.pos - b.pos })

	var names []string
	seen := make(map[string]struct{}, len(reads))

	for _, read := range reads {
		if _, ok := seen[read.name]; ok {
			continue
		}

		seen[read.name] = struct{}{}
		names = append(names, read.name)
	}

	return names
}

// CallsHelper reports whether any marker in data calls a helper. A helper can
// read state that is only there while a scan runs, such as the scan's network
// authority or the clock, so a value that calls one is not a fixed value.
func CallsHelper(data string) bool {
	for _, match := range findVariableMatches(data) {
		if len(match) < 2 {
			continue
		}

		compiled, err := compileExpression(match[1])
		if err != nil {
			continue
		}

		for _, token := range compiled.Tokens() {
			if token.Kind == govaluate.FUNCTION {
				return true
			}
		}
	}

	return false
}

// braceReferences returns the names read by the {{ }} markers in data.
func braceReferences(data string, declared map[string]struct{}) []referencedName {
	var reads []referencedName

	// Markers are returned in order, so each one is found after the last.
	searched := 0

	for _, match := range findVariableMatches(data) {
		if len(match) < 2 {
			continue
		}

		pos := strings.Index(data[searched:], match[0])
		if pos < 0 {
			continue
		}

		pos += searched
		searched = pos + len(match[0])

		// A marker that names a declared key, or that is a single name, reads
		// that name alone. The expression parser reads the hyphens in
		// "{{x-csrf-token}}" as a subtraction and would report "token" as a
		// dependency, which closes a cycle when a declared key of that spelling
		// exists, even though the renderer substitutes the whole name by exact
		// lookup.
		if _, isDeclared := declared[match[1]]; isDeclared || markerNameOnly(match[1]) {
			reads = append(reads, referencedName{pos: pos, name: match[1]})

			continue
		}

		// A marker can hold another marker in a helper's string argument, as in
		// {{to_upper('{{second}}')}}. The parser reads that argument as a string
		// literal, so the names come from the markers inside it.
		if strings.Contains(match[1], "{{") {
			// Read the outer marker to its real end by brace depth, so a single
			// brace in a helper argument is text, and resume the scan after it.
			end := outerMarkerEnd(data, pos)
			if end < 0 {
				end = pos + len(match[0])
			}
			outer := data[pos+2 : end-2]
			searched = end

			// The markers inside the outer one name what it reads.
			for _, name := range ReferencedNamesWithDeclared(outer, declared) {
				reads = append(reads, referencedName{pos: pos, name: name})
			}

			// So do the names the outer expression reads beside them, which are
			// not markers and so are invisible to the scan above.
			if compiled, err := compileExpression(outer); err == nil {
				for _, name := range compiled.Vars() {
					reads = append(reads, referencedName{pos: pos, name: name})
				}
			}
			continue
		}

		// What reaches here is an expression or a helper call, and both parse to
		// the names they read.
		compiled, err := compileExpression(match[1])

		// The renderer gives an exact key precedence over the expression the
		// marker parses to, so the marker's own text is a candidate name beside
		// the names it reads. A call is the exception, unless it fails to parse
		// or reads nothing. The caller drops the candidates that are not
		// declared keys.
		if err != nil || len(compiled.Vars()) == 0 || !isCallMarker(match[1]) {
			reads = append(reads, referencedName{pos: pos, name: match[1]})
		}

		if err != nil {
			continue
		}

		for _, name := range compiled.Vars() {
			reads = append(reads, referencedName{pos: pos, name: name})
		}
	}

	return reads
}

// outerMarkerEnd returns the offset just past the marker that starts at start,
// counting a nested "{{" as another level and ignoring single braces. It returns
// -1 when the marker is not closed.
func outerMarkerEnd(data string, start int) int {
	depth := 0
	for index := start; index < len(data); index++ {
		switch {
		case strings.HasPrefix(data[index:], "{{"):
			depth++
			index++
		case strings.HasPrefix(data[index:], "}}"):
			depth--
			if depth == 0 {
				return index + 2
			}
			index++
		}
	}

	return -1
}

// markerNameOnly reports whether the text between two braces is a single name
// rather than an expression: letters, digits, underscores, hyphens and dots. A
// name can hold a hyphen or a dot, which the expression parser reads as an
// operator or a field, and the renderer still substitutes the whole name.
func markerNameOnly(text string) bool {
	if text == "" {
		return false
	}

	for index := 0; index < len(text); index++ {
		switch char := text[index]; {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case char == '_' || char == '-' || char == '.':
		default:
			return false
		}
	}

	return true
}

// isCallMarker reports whether a marker is a helper call, whose arguments name
// what it reads, rather than an expression that can itself be a declared key.
func isCallMarker(marker string) bool {
	marker = strings.TrimSpace(marker)
	for index := 0; index < len(marker); index++ {
		char := marker[index]
		switch {
		case char == '(':
			return index > 0
		case char == '_' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9':
		default:
			return false
		}
	}

	return false
}

// sectionReferences returns the names read by the § § markers in data.
func sectionReferences(data string) []referencedName {
	var reads []referencedName

	for offset := 0; offset < len(data); {
		open := strings.Index(data[offset:], marker.General)
		if open < 0 {
			break
		}

		pos := offset + open
		rest := data[pos+len(marker.General):]

		end := strings.Index(rest, marker.General)
		if end < 0 {
			break
		}

		// Every span between two delimiters is a candidate name, including one
		// holding spaces: a key does not have to look like an identifier, and the
		// renderer looks "a b" up like any other. A span of nothing but space is
		// the text between two markers, not a name, and recording it would make a
		// declared " " key a dependency of a value that never reads it.
		if name := rest[:end]; strings.TrimSpace(name) != "" {
			reads = append(reads, referencedName{pos: pos, name: name})
		}

		// The delimiter that closes a marker also opens the next one, so the scan
		// always resumes on it: §unknown§second§ is two markers, and §known§ §second§
		// has one after the text between them. Skipping the shared delimiter loses
		// whichever marker follows.
		offset = pos + len(marker.General) + end
	}

	return reads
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
