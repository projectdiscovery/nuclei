package expressions

import (
	"errors"
	"regexp"
	"sort"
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

// ReferencedNames returns the names data reads: the name of every plain
// placeholder, and every variable of every expression marker. Names come back as
// the scanners find them, without repeats; the callers use them as a set.
//
// It reads a template value and reports what that value depends on, so a
// caller can work out which values have to be evaluated before it.
func ReferencedNames(data string) []string {
	return referencedNames(data, nil)
}

// ReferencedNamesWithDeclared returns the names data reads when declared holds
// the keys a plain placeholder can name. A marker whose whole text is a
// declared key reads only that key, so the expression tokens of a hyphenated
// key such as {{x-csrf-token}} are not reported as separate reads.
func ReferencedNamesWithDeclared(data string, declared map[string]struct{}) []string {
	return referencedNames(data, declared)
}

func referencedNames(data string, declared map[string]struct{}) []string {
	reads := append(braceReferences(data, declared), sectionReferences(data)...)

	var names []string
	seen := make(map[string]struct{}, len(reads))

	for _, name := range reads {
		if _, ok := seen[name]; ok {
			continue
		}

		seen[name] = struct{}{}
		names = append(names, name)
	}

	return names
}

// braceReferences returns the names read by the {{ }} markers in data.
func braceReferences(data string, declared map[string]struct{}) []string {
	var reads []string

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

		// The text between the braces is a candidate key whatever it parses
		// as: "{{123}}" parses as a number and "{{user-token}}" as a
		// subtraction, yet each names a key. The caller drops candidates that
		// are not declared keys.
		reads = append(reads, match[1])

		// A marker that names a declared key is a plain placeholder, even when
		// the key also parses as an expression.
		if _, ok := declared[match[1]]; ok {
			continue
		}

		// A marker that is a single name reads that name alone. The expression
		// parser reads the hyphens in "{{x-csrf-token}}" as a subtraction and
		// would report "token" as a dependency, which closes a cycle when a
		// declared key of that spelling exists, even though the renderer
		// substitutes the whole name by exact lookup.
		if markerNameOnly(match[1]) {
			continue
		}

		// An expression also reads the names of its variables.
		compiled, err := compileExpression(match[1])
		if err != nil {
			continue
		}

		reads = append(reads, compiled.Vars()...)
	}

	return reads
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

// sectionReferences returns the names read by the § § markers in data.
func sectionReferences(data string) []string {
	var reads []string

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
			reads = append(reads, name)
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
// input contains unresolved {{<pattern-here>}} or §<pattern-here>§ variables.
func ContainsUnresolvedVariables(items ...string) error {
	for _, data := range items {
		if names := unresolvedMarkerNames(data); len(names) > 0 {
			return errors.New("unresolved variables found: " + strings.Join(names, ","))
		}
	}

	return nil
}

// ContainsUnresolvedBraceVariables returns an error with variable names if the
// passed input contains unresolved {{<pattern-here>}} variables, and only that
// form.
//
// It is for callers whose own resolver understands nothing else. The DSL
// expression path resolves markers inside string literals by recompiling the
// expression, and a section marker it cannot replace would leave the expression
// unrunnable, so that path must not be told about the section form.
func ContainsUnresolvedBraceVariables(items ...string) error {
	for _, data := range items {
		if names := unresolvedMarkerNamesIn(data, false, nil); len(names) > 0 {
			return errors.New("unresolved variables found: " + strings.Join(names, ","))
		}
	}

	return nil
}

// decodedSectionMarkers returns data with a percent-encoded § replaced by the
// character, so a marker that reached the request as %C2%A7name%C2%A7 is read the
// same way as §name§, and the offset in data each byte of the result came from,
// so a decoded marker stays ordered against the ones read from the text as it is.
//
// Only the UTF-8 escape is decoded. A bare %A7 is left alone: it is also the last
// byte of other escaped characters, so 大 (%E5%A4%A7) and Ч (%D0%A7) would turn
// into markers.
func decodedSectionMarkers(data string) (string, []int) {
	if !strings.Contains(data, "%") {
		return data, nil
	}

	var decoded strings.Builder
	decoded.Grow(len(data))
	origin := make([]int, 0, len(data))
	for i := 0; i < len(data); {
		size := escapedSectionMarkerLen(data[i:])
		if size == 0 {
			origin = append(origin, i)
			decoded.WriteByte(data[i])
			i++

			continue
		}
		for range len("§") {
			origin = append(origin, i)
		}
		decoded.WriteString("§")
		i += size
	}

	return decoded.String(), origin
}

// escapedSectionMarkerLen returns the length of the escaped § at the start of
// data, in either case, or zero when there is none.
func escapedSectionMarkerLen(data string) int {
	for _, escaped := range []string{"%C2%A7", "%C2%a7", "%c2%A7", "%c2%a7"} {
		if strings.HasPrefix(data, escaped) {
			return len(escaped)
		}
	}

	return 0
}

// markerSpan is a byte range in the text as it is, used to tell a section marker
// that belongs to a brace match from one that stands on its own.
type markerSpan struct{ start, end int }

// braceSpanCursor walks the ordered, non-overlapping brace matches once while
// the caller's spans advance, so telling whether a span is inside a brace costs
// one step per span instead of one comparison per brace for every marker.
type braceSpanCursor struct {
	spans []markerSpan
	next  int
}

// contains reports whether the span lies within one of the brace matches.
func (c *braceSpanCursor) contains(start, end int) bool {
	for c.next < len(c.spans) && c.spans[c.next].end <= start {
		c.next++
	}
	if c.next >= len(c.spans) {
		return false
	}

	span := c.spans[c.next]

	return start >= span.start && end <= span.end
}

// unresolvedMarkerNames returns the names of the markers in data that rendering
// did not resolve, in the order they appear.
//
// Both marker forms count. The replacer substitutes §name§ exactly as it
// substitutes {{name}}, so a section marker that survived rendering is unresolved
// for the same reason a brace one is, and a guard that saw only the brace form
// let a request carrying §missing§ go to the target.
//
// A brace marker that holds an expression the expression engine can still solve
// is not unresolved, which is why those are filtered out here.
func unresolvedMarkerNames(data string) []string {
	return unresolvedMarkerNamesIn(data, true, nil)
}

// unresolvedMarkerNamesIn reads the markers of the forms it is asked for. It
// works on one buffer: the section form is read from the copy with its encoded
// spelling decoded, so a name is never sliced out of a buffer whose offsets do
// not match the one the regex ran on, and both forms are ordered against each
// other by the same offsets.
func unresolvedMarkerNamesIn(data string, includeSections bool, known func(string) bool) []string {
	type foundMarker struct {
		pos  int
		name string
	}

	var markers []foundMarker

	// Where each brace match sits in the text as it is. A section marker inside
	// one belongs to that name or expression, so the section scan below has to
	// know the spans to leave them alone.
	var braceSpans []markerSpan

	// The brace form is read from the text as it is: the key the replacer looks
	// up is the text between the braces, so reading it through the decoded copy
	// would reject a key that carries an escaped section character.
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
		braceSpans = append(braceSpans, markerSpan{start: pos, end: pos + len(match[0])})

		// Skip if the match is an expression. A name carrying a section marker is
		// not one, even when the rest of it is digits and operators: § is not a
		// character the expression engine reads, so §1§2§3§ must be reported.
		if numericalExpressionRegex.MatchString(match[1]) && !strings.Contains(match[1], "§") {
			continue
		}
		// or if it contains only literals (can be solved from expression engine)
		if hasLiteralsOnly(match[1]) {
			continue
		}

		// A name that holds a section marker is a name, not an expression the
		// engine can solve: it is what the request carries, so the marker is
		// reported instead of being read as an operator. An expression the engine
		// can solve is skipped above, so a quoted section character inside one,
		// such as md5('§'), is left alone.
		if strings.Contains(match[1], "§") {
			markers = append(markers, foundMarker{pos: pos, name: match[1]})

			continue
		}

		markers = append(markers, foundMarker{pos: pos, name: match[1]})
	}
	if includeSections {
		decoded, origin := decodedSectionMarkers(data)
		// A marker the braces already carry belongs to that name: the brace pass
		// reads the name as written, so a section character inside one can neither
		// open nor close a marker of its own. The delimiters are collected in
		// order, with the offset in data each one came from.
		type sectionDelimiter struct {
			pos    int
			origin int
		}
		braces := braceSpanCursor{spans: braceSpans}
		var delimiters []sectionDelimiter
		for i := 0; i < len(decoded); {
			if !strings.HasPrefix(decoded[i:], "§") {
				i++

				continue
			}
			pos := i
			if len(origin) > 0 && pos < len(origin) {
				pos = origin[pos]
			}
			if !braces.contains(pos, pos+len("§")) {
				delimiters = append(delimiters, sectionDelimiter{pos: i, origin: pos})
			}
			i += len("§")
		}

		// A delimiter a resolved marker takes is not in the text the request
		// carries, so the markers are read from the delimiters that are left.
		// The replacer resolves a pair and continues past the delimiter that
		// closed it, and a pair that fails leaves its opener and asks again from
		// that delimiter, so which delimiters survive depends on the names.
		consumed := make([]bool, len(delimiters))
		if known != nil {
			pending := -1
			for index := 0; index < len(delimiters); index++ {
				if pending < 0 {
					pending = index

					continue
				}
				name := decoded[delimiters[pending].pos+len("§") : delimiters[index].pos]
				if known(name) {
					consumed[pending] = true
					consumed[index] = true
					pending = -1

					continue
				}
				pending = index
			}
		}

		// An empty name is not a marker, and a delimiter that follows another one
		// opens the marker instead of closing an empty one.
		// The delimiters a resolved marker took are gone from the text, so the
		// ones around it end up next to each other: §first§known§last§ renders
		// as §firstvaluelast§, which is a marker of its own, and the pairing
		// below reads it as one.
		open := -1
		for index := range delimiters {
			if consumed[index] {
				continue
			}
			if open < 0 || delimiters[open].pos+len("§") == delimiters[index].pos {
				open = index

				continue
			}
			markers = append(markers, foundMarker{
				pos:  delimiters[open].origin,
				name: decoded[delimiters[open].pos+len("§") : delimiters[index].pos],
			})
			open = -1
		}
	}
	sort.SliceStable(markers, func(i, j int) bool { return markers[i].pos < markers[j].pos })

	names := make([]string, 0, len(markers))
	for _, m := range markers {
		names = append(names, m.name)
	}

	return names
}

// ContainsVariablesWithNames returns an error with variable names if the passed
// input contains unresolved {{<pattern-here>}} or §<pattern-here>§ variables within
// the provided list
func ContainsVariablesWithNames(names map[string]interface{}, items ...string) error {
	var unresolvedVariables []string
	for _, data := range items {
		for _, name := range unresolvedMarkerNamesIn(data, true, knownName(names)) {
			if _, ok := names[name]; !ok {
				unresolvedVariables = append(unresolvedVariables, name)
			}
		}
	}
	if len(unresolvedVariables) > 0 {
		return errors.New("unresolved variables with values found: " + strings.Join(unresolvedVariables, ","))
	}

	return nil
}

// knownName reports whether name is one the replacer would substitute, so the
// section scan can pair the delimiters the way the replacer does.
func knownName(names map[string]interface{}) func(string) bool {
	return func(name string) bool {
		_, ok := names[name]

		return ok
	}
}

// ContainsVariablesWithIgnoreList returns an error with variable names if the passed
// input contains unresolved {{<pattern-here>}} or §<pattern-here>§ other than the ones
// listed in the ignore list
func ContainsVariablesWithIgnoreList(skipNames map[string]interface{}, items ...string) error {
	var unresolvedVariables []string
	for _, data := range items {
		for _, name := range unresolvedMarkerNamesIn(data, true, knownName(skipNames)) {
			if _, ok := skipNames[name]; ok {
				continue
			}
			unresolvedVariables = append(unresolvedVariables, name)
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
