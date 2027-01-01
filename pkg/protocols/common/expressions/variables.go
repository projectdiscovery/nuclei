package expressions

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
)

// isNumericalExpression reports whether data is made of digits and punctuation
// only, the same set ^[0-9+\-/\W]+$ matches: no ASCII letter and no underscore.
func isNumericalExpression(data string) bool {
	if data == "" {
		return false
	}

	for i := 0; i < len(data); i++ {
		c := data[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			return false
		}
	}

	return true
}

// ErrUnresolvedVariables is wrapped by every error that reports unresolved
// template variables, so callers can classify it with errors.Is.
var ErrUnresolvedVariables = errors.New("unresolved variables")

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
	// noQuoteFrom and noQuoteTo bound a range with no quote, and
	// noCloserFrom and noCloserTo a range with no closing pair. A fallback
	// scan that starts inside one of them skips to its end, so a run of
	// unmatched openers does not scan the same window for every marker.
	noQuoteFrom  int
	noQuoteTo    int
	noCloserFrom int
	noCloserTo   int
}

// hasQuote reports whether data[start:limit] holds a quote, reusing any
// earlier search over the same range.
func (m *scanMemo) hasQuote(data string, start, limit int) bool {
	from := start
	if m.noQuoteTo > m.noQuoteFrom && from >= m.noQuoteFrom && from < m.noQuoteTo {
		from = m.noQuoteTo
	}
	if from >= limit {
		return false
	}
	if strings.ContainsAny(data[from:limit], `"'`) {
		return true
	}
	if m.noQuoteTo > m.noQuoteFrom && from == m.noQuoteTo {
		m.noQuoteTo = limit
	} else {
		m.noQuoteFrom = from
		m.noQuoteTo = limit
	}
	return false
}

// skipNoCloser returns start, or the end of the range already known to hold no
// closing pair when start falls inside it.
func (m *scanMemo) skipNoCloser(start int) int {
	if m.noCloserTo > m.noCloserFrom && start >= m.noCloserFrom && start < m.noCloserTo {
		return m.noCloserTo
	}
	return start
}

// recordNoCloser remembers that data[from:limit] holds no closing pair.
func (m *scanMemo) recordNoCloser(from, limit int) {
	if m.noCloserTo > m.noCloserFrom && from == m.noCloserTo {
		m.noCloserTo = limit
	} else {
		m.noCloserFrom = from
		m.noCloserTo = limit
	}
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
	matches, _ := scanVariableMatches(data)

	return matches
}

// scanVariableMatches returns the markers in data, and whether the scan read
// every marker the renderer would evaluate.
//
// The scan is bounded in two places, markerFallbackAttempts closing pairs and
// markerFallbackWindow bytes, so on some values it gives up before it knows
// which marker the renderer reads. complete is false for those: the markers it
// returned are the ones it could read, not all of them.
func scanVariableMatches(data string) (matches [][]string, complete bool) {
	matches, complete, _ = scanVariableMatchesCounting(data)

	return matches, complete
}

// scanVariableMatchesCounting is scanVariableMatches with the number of markers
// that needed a reading after the strictest one, so a caller can tell a complete
// marker from one that fell back to a looser closer.
func scanVariableMatchesCounting(data string) (matches [][]string, complete bool, fallbacks int) {
	// An opening marker starts with two raw braces or includes a %7 escape.
	// The latter also covers markers that mix raw and encoded braces.
	if !strings.Contains(data, "{{") && !strings.Contains(data, "%7") {
		return nil, true, 0
	}
	complete = true
	var memo scanMemo
	for i := 0; i < len(data); {
		a, ea := brace(data, i, true)
		b, eb := 0, false
		if a > 0 {
			b, eb = brace(data, i+a, true)
		}
		rawOpen := !ea && !eb
		if a == 0 || b == 0 {
			// Only a raw brace or a %7 escape can start the next marker, so the
			// scan jumps to the next one instead of reading every byte.
			next := strings.IndexAny(data[i+1:], "{%")
			if next < 0 {
				break
			}
			i += 1 + next
			continue
		}
		nameStart := i + a + b
		// A marker that is a plain name closed by two raw braces, which is the
		// shape almost every template writes, needs no scan at all.
		if !ea && !eb {
			if nameEnd, ok := plainNameEnd(data, nameStart); ok {
				end := nameEnd + len("}}")
				for end < len(data) && strings.IndexByte(`"')}`, data[end]) >= 0 {
					end++
				}
				matches = append(matches, []string{data[i:end], data[nameStart:nameEnd]})
				i = end
				continue
			}
		}
		// Strictest reading first; a marker that does not close that way falls
		// back to a looser one (any closing pair, quotes ignored).
		var name string
		var end int
		var ok bool
		loosest := [2]bool{false, false}
		for _, attempt := range [][2]bool{{true, rawOpen}, {false, rawOpen}, {true, false}, loosest} {
			// Reaching the loosest reading means every stricter one failed, so
			// the marker did not close where its text says.
			if attempt == loosest {
				fallbacks++
			}
			if name, end, ok = scanMarker(data, nameStart, attempt[0], attempt[1], &memo); ok {
				break
			}
		}
		// A marker that stopped early on a brace in a string literal is read to
		// the closing pair whose text parses as an expression. A short reading
		// that already parses is complete, so looking past its closer can only
		// cost time.
		searched := true
		if !ok || !isScanExpression(name) {
			longer, longerEnd, found, reached := scanToParsingCloser(data, nameStart, end, ok, &memo)
			if found {
				name, end, ok = longer, longerEnd, true
			}
			searched = reached
			if !searched {
				complete = false
			}
		}
		// A name that holds a lone } stops the scan, but the renderer still
		// reads it: it takes the text up to the next closing pair as the key, so
		// {{foo}bar}} reads the key foo}bar. Record that reading, or a value that
		// reads such a key is classified as static and keeps the decode-time
		// result. A search the bound cut short says nothing about the marker, so
		// it is left unread rather than guessed at.
		if !ok && searched {
			if plainName, plainEnd, found := scanPlainName(data, nameStart); found {
				name, end, ok = plainName, plainEnd, true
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

	return matches, complete, fallbacks
}

// scanPlainName reads a marker whose name holds a lone } the way the renderer
// does: the key is the text up to the next closing pair, so {{foo}bar}} reads
// the key foo}bar. A later opening pair ends the reading, because a placeholder
// the renderer cannot resolve does not swallow the one that follows it: it looks
// again one byte later instead. It reports false when no closing pair follows.
func scanPlainName(data string, start int) (name string, end int, ok bool) {
	for i := start; i < len(data); i++ {
		if opener(data, i) {
			return "", 0, false
		}

		if n, _, _ := closer(data, i); n > 0 {
			// A key this reads holds the lone } the scan stopped on; an empty
			// name is the closer of an empty marker, which no reading finds.
			if name = data[start:i]; name == "" || !strings.Contains(name, "}") {
				return "", 0, false
			}

			return name, i + n, true
		}
	}

	return "", 0, false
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
//
// searched reports whether the search reached a closing pair or the end of the
// text. It is false when a bound stopped it before either, so a marker it did
// not find is one the scan could not read rather than one that is not there.
func scanToParsingCloser(data string, start, search int, found bool, memo *scanMemo) (name string, end int, ok bool, searched bool) {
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
		if !memo.hasQuote(data, start, limit) {
			return "", 0, false, limit == len(data)
		}
	} else if !memo.hasQuote(data, start, search) {
		return "", 0, false, true
	}

	for iterations := 0; iterations < markerFallbackAttempts; iterations++ {
		from := memo.skipNoCloser(search)
		closeAt, width := -1, 0
		for i := from; i < limit; i++ {
			if n, _, _ := closer(data, i); n > 0 {
				closeAt, width = i, n
				break
			}
		}
		if closeAt < 0 {
			// No closing pair inside the window. A marker that closes past it is
			// read here as if it closed nowhere, so the search only finished when
			// the window reached the end of the value.
			if from < limit {
				memo.recordNoCloser(from, limit)
			}
			return "", 0, false, limit == len(data)
		}

		// The name is the text before the closing pair, and end is the index
		// after it, as scanMarker returns them.
		name := data[start:closeAt]
		if canParse, extendable := markerTextCanParse(name); !canParse {
			// An unclosed quote can close in a longer reading, but a brace
			// outside a string stays outside in one, so a later closing pair
			// cannot make this text parse.
			if !extendable {
				return "", 0, false, true
			}
		} else if parsesAsScanExpression(name) {
			return name, closeAt + width, true, true
		}

		search = closeAt + width
	}

	// Every attempt went on a closing pair that does not parse. A later one might,
	// and the renderer reads to it, so this scan did not finish either.
	return "", 0, false, false
}

// isScanExpression reports whether a marker's text is an expression this scan
// can read. The renderer accepts helper calls and expressions that read a base
// value. No base is known here, so a functionless expression that reads a
// variable counts as one as well.
func isScanExpression(name string) bool {
	if canParse, _ := markerTextCanParse(name); !canParse {
		return false
	}

	return parsesAsScanExpression(name)
}

// parsesAsScanExpression reports whether marker text that holds no unclosed
// quote or bare brace parses as an expression this scan can read.
func parsesAsScanExpression(name string) bool {
	if isExpression(name, nil) {
		return true
	}

	compiled, err := compileExpression(name)
	return err == nil && len(compiled.Vars()) > 0
}

// markerTextCanParse reports whether a marker's text can parse as an
// expression: its quotes are closed and no brace sits outside a string.
// extendable says whether closing an open quote in later text could still make
// the text parse. Checking first keeps a run of quotes and braces in target
// text from reaching the parser for every closing pair the fallback scan
// tries.
func markerTextCanParse(text string) (canParse, extendable bool) {
	var quote byte
	escaped := false
	for index := 0; index < len(text); index++ {
		char := text[index]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			switch char {
			case '\\':
				escaped = true
			case quote:
				quote = 0
			}
			continue
		}
		switch char {
		case '"', '\'':
			quote = char
		case '{', '}':
			return false, false
		}
	}

	return quote == 0, true
}

// markerFallbackWindow is how far past a marker's opening braces the reading of
// a marker cut short by a brace inside a string literal is looked for.
//
// A string literal with a brace longer than this window keeps the short reading,
// so a marker whose argument holds one is left as written: with a 4096 window,
// {{len('{' + 4100 x's + '}' + u)}} does not render. The longest literal of that
// shape in nuclei-templates is 1676 characters, so the window covers every
// template that ships, and a longer one costs a marker that stays raw rather
// than a scan that follows the marker to the end of the input.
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

// ValueAnalysis is what one scan of a template value found.
type ValueAnalysis struct {
	// Names are the names the value reads: the name of every plain placeholder,
	// and every variable of every expression marker, in the order their markers
	// appear and without repeats.
	Names []string
	// CallsHelper reports whether a marker in the value calls a helper. A helper
	// can read state that is only there while a scan runs, such as the scan's
	// network authority or the clock, so a value that calls one is not a fixed
	// value.
	CallsHelper bool
	// Complete reports whether the scan read every marker the renderer would
	// evaluate. The scan is bounded, so a value can hold a marker it stopped
	// short of: Complete is false then, and "reads nothing" from an incomplete
	// scan is not proof that the value cannot change.
	Complete bool
}

// AnalyzeValue reads a template value once and reports what it depends on.
//
// It reads the value the way the renderer does, so a caller can work out which
// values have to be evaluated before it, and which of them can be kept.
func AnalyzeValue(data string) ValueAnalysis {
	return analyzeValue(data, nil, "")
}

func analyzeValue(data string, declared map[string]struct{}, self string) ValueAnalysis {
	matches, complete := scanVariableMatches(data)

	return ValueAnalysis{
		Names:       referencedNames(data, matches, declared, self),
		CallsHelper: callsHelper(matches),
		Complete:    complete,
	}
}

// plainNameEnd returns the index of the closing pair that follows a plain
// marker name at data[start:], when the name is made of letters, digits and
// underscores and the pair is two raw braces.
func plainNameEnd(data string, start int) (int, bool) {
	i := start
	for i < len(data) {
		c := data[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			i++
			continue
		}

		break
	}

	if i == start || i+1 >= len(data) || data[i] != '}' || data[i+1] != '}' {
		return 0, false
	}

	return i, true
}

// ReferencedNames returns the names data reads: the name of every plain
// placeholder, and every variable of every expression marker. Names are
// returned in the order their markers appear, without repeats.
//
// It reads a template value and reports what that value depends on, so a
// caller can work out which values have to be evaluated before it.
func ReferencedNames(data string) []string {
	return AnalyzeValue(data).Names
}

// ReferencedNamesWithDeclared returns the names data reads when declared holds
// the keys a plain placeholder can name. A marker whose whole text is a
// declared key reads only that key, so the expression tokens of a hyphenated
// key such as {{x-csrf-token}} are not reported as separate reads.
func ReferencedNamesWithDeclared(data string, declared map[string]struct{}) []string {
	return analyzeValue(data, declared, "").Names
}

// ReferencedNamesForValue is ReferencedNamesWithDeclared for one variable's
// value. A marker whose whole text is self names the variable itself, so it is
// not a plain placeholder: the names its expression reads are reported, or the
// value would be evaluated before the variables it needs.
func ReferencedNamesForValue(data string, declared map[string]struct{}, self string) []string {
	return analyzeValue(data, declared, self).Names
}

// CallsHelper reports whether any marker in data calls a helper. A helper can
// read state that is only there while a scan runs, such as the scan's network
// authority or the clock, so a value that calls one is not a fixed value.
func CallsHelper(data string) bool {
	return AnalyzeValue(data).CallsHelper
}

// referencedNames returns the names the markers in matches read.
func referencedNames(data string, matches [][]string, declared map[string]struct{}, self string) []string {
	reads := braceReferences(data, matches, declared, self)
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

// callsHelper reports whether a marker in matches calls a helper.
func callsHelper(matches [][]string) bool {
	for _, match := range matches {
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

// braceReferences returns the names read by the {{ }} markers in data, whose
// matches are the ones scanVariableMatches found.
func braceReferences(data string, matches [][]string, declared map[string]struct{}, self string) []referencedName {
	var reads []referencedName

	// Markers are returned in order, so each one is found after the last.
	searched := 0

	for _, match := range matches {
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
		// lookup. A marker that names the value being read is the exception, and
		// it stays one when the name is spelled with a hyphen or a dot: while
		// that value is being evaluated its exact key is missing, so the renderer
		// falls back to the expression the text parses to and the operands are
		// dependencies.
		if _, isDeclared := declared[match[1]]; match[1] != self && (isDeclared || markerNameOnly(match[1])) {
			reads = append(reads, referencedName{pos: pos, name: match[1]})

			continue
		}

		// The renderer gives an exact key precedence over the expression the
		// marker parses to, so the marker's own text is a candidate name beside
		// the names it reads. A call is the exception, unless it fails to parse
		// or reads nothing. The caller drops the candidates that are not
		// declared keys.
		//
		// A marker whose text holds another marker reads that inner marker's
		// names too: the inner marker is replaced before the outer expression is
		// evaluated, so a value depending on it has to run after what it names.
		var nestedReads []referencedName
		if strings.Contains(match[1], "{{") || strings.Contains(match[1], "%7") {
			nestedMatches, _ := scanVariableMatches(match[1])
			if len(nestedMatches) > 0 {
				nameOffset := strings.Index(match[0], match[1])
				if nameOffset < 0 {
					nameOffset = 0
				}
				nestedReads = braceReferences(match[1], nestedMatches, declared, "")
				for index := range nestedReads {
					nestedReads[index].pos += pos + nameOffset
				}
			}
		}

		compiled, err := compileExpression(match[1])

		if err != nil || (len(compiled.Vars()) == 0 && len(nestedReads) == 0) || !isCallMarker(match[1]) {
			reads = append(reads, referencedName{pos: pos, name: match[1]})
		}

		if err == nil {
			for _, name := range compiled.Vars() {
				reads = append(reads, referencedName{pos: pos, name: name})
			}
		}

		reads = append(reads, nestedReads...)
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
	type section struct {
		pos, close int
		name       string
	}

	// Every span between two delimiters is a candidate name, including one
	// holding spaces: a key does not have to look like an identifier, and the
	// renderer looks "a b" up like any other.
	var sections []section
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

		sections = append(sections, section{pos: pos, close: pos + len(marker.General) + end, name: rest[:end]})

		// The delimiter that closes a marker also opens the next one, so the scan
		// always resumes on it: §unknown§second§ is two markers, and §known§ §second§
		// has one after the text between them. Skipping the shared delimiter loses
		// whichever marker follows.
		offset = pos + len(marker.General) + end
	}

	var reads []referencedName

	for index, current := range sections {
		if strings.TrimSpace(current.name) != "" {
			reads = append(reads, referencedName{pos: current.pos, name: current.name})

			continue
		}

		// A span of nothing but space is normally the text between two markers,
		// and recording it would make a declared " " key a dependency of a value
		// that never reads it. A standalone § § is a marker of its own, though: the
		// renderer looks the space up like any other key, so it is kept unless a
		// non-empty marker shares both of its delimiters.
		betweenMarkers := index > 0 && index+1 < len(sections) &&
			sections[index-1].close == current.pos && strings.TrimSpace(sections[index-1].name) != "" &&
			sections[index+1].pos == current.close && strings.TrimSpace(sections[index+1].name) != ""
		if betweenMarkers {
			continue
		}

		reads = append(reads, referencedName{pos: current.pos, name: current.name})
	}

	return reads
}

// hasUnresolvedNestedMarker reports whether a marker's name still holds a
// marker. The renderer resolves the inner marker first, so one that is still
// here names a variable nothing filled: the value was never set, and the call
// cannot be solved from literals however well formed it looks.
func hasUnresolvedNestedMarker(name string) bool {
	// A raw pair inside the name opens a marker of its own only when it is
	// closed later in the name. A bare {{ is text a string literal carries:
	// to_lower("{{") is not a nested marker. An encoded pair (%7b%7b) is text
	// as well.
	_, after, found := strings.Cut(name, "{{")
	return found && strings.Contains(after, "}}")
}

// ContainsUnresolvedVariables returns an error with variable names if the passed
// input contains unresolved {{<pattern-here>}} or §<pattern-here>§ variables.
func ContainsUnresolvedVariables(items ...string) error {
	for _, data := range items {
		if names := unresolvedMarkerNames(data); len(names) > 0 {
			return fmt.Errorf("%w found: %s", ErrUnresolvedVariables, strings.Join(names, ","))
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
	if !hasEscapedSectionMarker(data) {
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

// hasEscapedSectionMarker reports whether data holds an escaped § in any of its
// four casings. A body that carries only a plain % needs no decoding, and the
// offset table is a machine word per byte, so building it for every request that
// happens to hold a percent sign would cost far more than the scan.
func hasEscapedSectionMarker(data string) bool {
	for i := 0; i < len(data); i++ {
		if data[i] == '%' && escapedSectionMarkerLen(data[i:]) != 0 {
			return true
		}
	}

	return false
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
	return unresolvedMarkerNamesIn(data, nil)
}

// unresolvedMarkerNamesIn reads both marker forms. It
// works on one buffer: the section form is read from the copy with its encoded
// spelling decoded, so a name is never sliced out of a buffer whose offsets do
// not match the one the regex ran on, and both forms are ordered against each
// other by the same offsets.
func unresolvedMarkerNamesIn(data string, known func(string) bool) []string {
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

		// A marker that still holds another marker names no declared variable,
		// and the value inside it was never set.
		if hasUnresolvedNestedMarker(match[1]) {
			markers = append(markers, foundMarker{pos: pos, name: match[1]})

			continue
		}

		// Skip if the match is an expression. A name carrying a section marker is
		// not one, even when the rest of it is digits and operators: § is not a
		// character the expression engine reads, so §1§2§3§ must be reported.
		if isNumericalExpression(match[1]) && !strings.Contains(match[1], "§") {
			continue
		}
		// Text that is the target's own templating is not a name the renderer
		// looks up.
		if isTargetTemplateText(match[1]) {
			continue
		}
		// or if it contains only literals (can be solved from expression engine)
		if hasLiteralsOnly(match[1]) {
			continue
		}

		// A name that holds a section marker is a name, not an expression the
		// engine can solve: it is what the request carries, so the marker is
		// reported instead of being read as an operator. The numeric-expression
		// skip above leaves such a name alone for the same reason, so an
		// expression the engine can solve never reaches this append, and a quoted
		// section character inside one, such as md5('§'), is left alone there.
		markers = append(markers, foundMarker{pos: pos, name: match[1]})
	}
	sectionMarkers, leftBehind := scanSectionMarkers(data, braceSpans, known)
	markers = append(markers, sectionMarkers...)
	// A marker whose closer went to a known name is not in the text the
	// request carries, so the scan that pairs the delimiters left does not
	// see it; it is reported here, beside the markers that survive.
	markers = append(markers, leftBehind...)
	sort.SliceStable(markers, func(i, j int) bool { return markers[i].pos < markers[j].pos })

	names := make([]string, 0, len(markers))
	for _, m := range markers {
		names = append(names, m.name)
	}

	return names
}

// foundMarker is one marker the scan reports: where it starts in data and the
// name it carries.
type foundMarker struct {
	pos  int
	name string
}

// sectionDelimiter is one § of the text, in the decoded copy the markers are
// read from and at the offset it came from in data.
type sectionDelimiter struct {
	pos    int
	origin int
}

// braceSpansIn returns the spans of the {{...}} markers in data, so a section
// character inside one is left to that expression instead of opening a marker.
func braceSpansIn(data string) []markerSpan {
	var spans []markerSpan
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
		spans = append(spans, markerSpan{start: pos, end: pos + len(match[0])})
	}
	return spans
}

// scanSectionMarkers reads the §name§ markers of data. It returns the markers
// the text carries, and the ones a name the caller knows took the closing
// delimiter of.
//
// A name the caller knows is substituted and its two delimiters leave the
// text. The replacer resolves a pair and continues past the delimiter that
// closed it, and a pair that fails leaves its opener and asks again from that
// delimiter, so which delimiters survive depends on the names. The markers are
// read from the delimiters that are left, paired in order, which joins the
// ones a resolved marker ends up between: §first§known§last§ renders as
// §firstvaluelast§ and is reported as first§known§last.
//
// A marker that fails loses the delimiter that would have closed it when the
// next name resolves, because that delimiter opens the next marker. The text
// then carries §missing<value>, a section sign with no closer, and its name is
// returned as left behind. Text between two markers is not left behind: it is
// written with the spaces around it, and a name a template declares does not
// hold them.
func scanSectionMarkers(data string, braceSpans []markerSpan, known func(string) bool) (markers, leftBehind []foundMarker) {
	decoded, origin := decodedSectionMarkers(data)
	// A marker the braces already carry belongs to that name: the brace pass
	// reads the name as written, so a section character inside one can neither
	// open nor close a marker of its own. The delimiters are collected in
	// order, with the offset in data each one came from.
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
	consumed := make([]bool, len(delimiters))
	// The name of each marker whose closer a resolved one took, by the index of
	// the delimiter that opened it.
	cut := make(map[int]string)
	if known != nil {
		pending := -1
		// The last pair the names did not resolve, waiting for the delimiter
		// that would close it to be taken by one that does.
		failedOpener, failedCloser := -1, -1
		for index := 0; index < len(delimiters); index++ {
			if pending < 0 {
				pending = index

				continue
			}
			name := decoded[delimiters[pending].pos+len("§") : delimiters[index].pos]
			if known(name) {
				consumed[pending] = true
				consumed[index] = true
				if failedCloser == pending {
					cut[failedOpener] = decoded[delimiters[failedOpener].pos+len("§") : delimiters[failedCloser].pos]
					failedOpener, failedCloser = -1, -1
				}
				pending = -1

				continue
			}
			failedOpener, failedCloser = pending, index
			pending = index
		}
	}

	// An empty name is not a marker, and a delimiter that follows another one
	// opens the marker instead of closing an empty one.
	open := -1
	for index := range delimiters {
		if consumed[index] {
			continue
		}
		if open < 0 || delimiters[open].pos+len("§") == delimiters[index].pos {
			open = index

			continue
		}
		// Prose such as "§ 5 und § 6" pairs two section signs around text with
		// spaces at its ends. A name a template declares does not hold them, so
		// the pair is text the request carries, not a marker. The sign that
		// ends such text closes nothing, so it may still open the next marker,
		// as in "§5 und §missing§".
		name := decoded[delimiters[open].pos+len("§") : delimiters[index].pos]
		if isPaddedSectionText(name) {
			open = index

			continue
		}
		markers = append(markers, foundMarker{pos: delimiters[open].origin, name: name})
		open = -1
	}

	// An opener left without a closer is not a marker of its own, unless the
	// delimiter that would have closed it went to a name the caller knows: the
	// text the request carries starts a marker there and never ends it.
	if name, ok := cut[open]; ok && name != "" && !isPaddedSectionText(name) {
		leftBehind = append(leftBehind, foundMarker{pos: delimiters[open].origin, name: name})
	}

	return markers, leftBehind
}

// isPaddedSectionText reports whether the text between two section signs starts
// or ends with a space, written as is or URL-encoded as + or %20. Such text is
// prose around a section sign, not a name.
func isPaddedSectionText(name string) bool {
	if startsWithSpace(name) || name != strings.TrimRightFunc(name, unicode.IsSpace) {
		return true
	}

	return strings.HasSuffix(name, "+") || strings.HasSuffix(name, "%20")
}

// startsWithSpace reports whether text starts with a space, written as is or
// URL-encoded as + or %20.
func startsWithSpace(text string) bool {
	if text != strings.TrimLeftFunc(text, unicode.IsSpace) {
		return true
	}

	return strings.HasPrefix(text, "+") || strings.HasPrefix(text, "%20")
}

// ContainsLeftBehindSectionMarkers reports the §name§ markers in items whose
// closing delimiter a name in known took. It is the shape a signature leaves in
// the body its template authored: the renderer substitutes the signature's own
// defaults before signing, so §missing§region§ renders as §missing<value> and
// the target receives a section sign the template never closed. A marker the
// renderer resolves later, such as a payload, is still a complete marker in the
// authored text and is not reported here.
func ContainsLeftBehindSectionMarkers(known map[string]interface{}, items ...string) error {
	var leftBehind []string
	for _, data := range items {
		_, cut := scanSectionMarkers(data, braceSpansIn(data), knownName(known))
		for _, marker := range cut {
			leftBehind = append(leftBehind, marker.name)
		}
	}
	if len(leftBehind) > 0 {
		return fmt.Errorf("%w found: %s", ErrUnresolvedVariables, strings.Join(leftBehind, ","))
	}

	return nil
}

// ContainsVariablesWithNames returns an error with variable names if the passed
// input contains unresolved {{<pattern-here>}} or §<pattern-here>§ variables within
// the provided list
func ContainsVariablesWithNames(names map[string]interface{}, items ...string) error {
	var unresolvedVariables []string
	for _, data := range items {
		for _, name := range unresolvedMarkerNamesIn(data, knownName(names)) {
			if _, ok := names[name]; !ok {
				unresolvedVariables = append(unresolvedVariables, name)
			}
		}
	}
	if len(unresolvedVariables) > 0 {
		return fmt.Errorf("%w with values found: %s", ErrUnresolvedVariables, strings.Join(unresolvedVariables, ","))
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
		for _, name := range unresolvedMarkerNamesIn(data, knownName(skipNames)) {
			if _, ok := skipNames[name]; ok {
				continue
			}
			unresolvedVariables = append(unresolvedVariables, name)
		}
	}

	if len(unresolvedVariables) > 0 {
		return fmt.Errorf("%w with values found: %s", ErrUnresolvedVariables, strings.Join(unresolvedVariables, ","))
	}

	return nil
}

// ReferencesVariables reports whether data contains a {{...}} marker that
// refers to a variable in names, either alone or inside an expression. It
// parses the marker but does not evaluate it.
func ReferencesVariables(data string, names map[string]interface{}) bool {
	for _, match := range findVariableMatches(data) {
		expr, err := compileExpression(match[1])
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

// isTargetTemplateText reports whether a marker's name is the target's own
// templating rather than a name the renderer looks up: it holds a lone } and a
// space or a parenthesis, and it is not an expression the DSL can evaluate.
func isTargetTemplateText(name string) bool {
	return strings.Contains(name, "}") && strings.ContainsAny(name, " \t()") && !parsesAsExpression(name)
}

// parsesAsExpression reports whether data is a valid DSL expression, such as
// replace(host, "}}", ""). Such a marker is evaluated at runtime, so it is a
// variable to resolve and never target-side templating, even when it holds a
// closing brace and a space or a parenthesis.
func parsesAsExpression(data string) bool {
	expr, err := compileExpression(data)
	return err == nil && expr != nil
}

// hasLiteralsOnly reports whether data parses as an expression that reads no
// value. The parse is shared with the rest of the package, because a request is
// checked for unresolved variables on every build and asks about the same
// markers every time.
func hasLiteralsOnly(data string) bool {
	expr, err := compileExpression(data)
	if err != nil {
		return false
	}

	if expr == nil {
		return true
	}

	return len(expr.Vars()) == 0
}
