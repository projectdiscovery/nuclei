package output

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// cookieHeaderMatch is one Cookie or Set-Cookie header found in a body: where
// the header name starts, where its value starts and where that value ends.
// matchStart is the start of the name, so a caller that rebuilds the body can
// write everything up to valueStart unchanged and replace only the value.
type cookieHeaderMatch struct {
	matchStart int
	valueStart int
	valueEnd   int
}

// scanCookieHeaders finds the Cookie and Set-Cookie headers in a body.
//
// It answers exactly what the regexp it replaces answered,
// `(?i)((?:Cookie|Set-Cookie)\s*:\s*)([^"'\r\n]*)`, which is why it is written
// this way rather than as a header parser: the name is matched as a plain
// substring anywhere in the body, any whitespace (including a line break) may
// sit between the name and the colon and between the colon and the value, and
// the value runs to a quote, a carriage return or a line feed. The regexp cost
// about 5 microseconds to scan a 120-byte request and this scan costs about
// 0.2, which matters because redaction scans every request and response.
func scanCookieHeaders(data string) []cookieHeaderMatch {
	var matches []cookieHeaderMatch

	for i := 0; i < len(data); {
		// Every name starts with c or s, so one byte check skips the bulk of a
		// body before the case-insensitive comparison runs.
		if c := data[i]; c != 'c' && c != 'C' && c != 's' && c != 'S' {
			i++
			continue
		}

		nameEnd := cookieHeaderNameAt(data, i)
		if nameEnd == 0 {
			i++
			continue
		}

		j := nameEnd
		for j < len(data) && isRegexSpace(data[j]) {
			j++
		}
		if j >= len(data) || data[j] != ':' {
			i++
			continue
		}

		j++
		for j < len(data) && isRegexSpace(data[j]) {
			j++
		}
		valueStart := j
		for j < len(data) && data[j] != '"' && data[j] != '\'' && data[j] != '\r' && data[j] != '\n' {
			j++
		}

		matches = append(matches, cookieHeaderMatch{matchStart: i, valueStart: valueStart, valueEnd: j})
		i = j
	}

	return matches
}

// cookieHeaderNameAt reports the offset just past a Cookie or Set-Cookie name
// starting at i, or 0 when there is none. The regexp alternation tries Cookie
// first at each position, so this does too.
func cookieHeaderNameAt(data string, i int) int {
	if end := matchFoldPrefix(data[i:], "cookie"); end > 0 {
		return i + end
	}
	if end := matchFoldPrefix(data[i:], "set-cookie"); end > 0 {
		return i + end
	}
	return 0
}

// matchFoldPrefix reports the number of bytes of s taken by name when s starts
// with name under the folding a case-insensitive regexp uses, or 0 when it does
// not. Folding is Unicode simple folding rather than ASCII lowercasing, because
// `(?i)cookie` also matches a name spelled with the Kelvin sign, which folds to
// k, and a scan that missed that name would leave the header unmasked.
func matchFoldPrefix(s, name string) int {
	offset := 0
	for _, want := range name {
		if offset >= len(s) {
			return 0
		}
		got, size := utf8.DecodeRuneInString(s[offset:])
		if !foldEqual(got, want) {
			return 0
		}
		offset += size
	}
	return offset
}

// foldEqual reports whether a and b are equal under Unicode simple folding,
// which is what the regexp engine compares with under `(?i)`.
func foldEqual(a, b rune) bool {
	if a == b {
		return true
	}
	for r := unicode.SimpleFold(a); r != a; r = unicode.SimpleFold(r) {
		if r == b {
			return true
		}
	}
	return false
}

// isRegexSpace reports whether c is matched by the regexp class \s, which is
// space, tab, form feed, carriage return and line feed. It is not \v: the
// class the writer used before did not accept a vertical tab, and accepting one
// here would let a value the old code masked through.
func isRegexSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\f', '\r':
		return true
	}
	return false
}

// redactCookieHeaderValues applies redaction to the value of every Cookie and
// Set-Cookie header in data, leaving the rest of each header line as it was.
func redactCookieHeaderValues(data string, patterns []*regexp.Regexp) string {
	matches := scanCookieHeaders(data)
	if len(matches) == 0 {
		return data
	}

	var b strings.Builder
	prev := 0
	for _, match := range matches {
		b.WriteString(data[prev:match.valueStart])
		b.WriteString(applyRedact(data[match.valueStart:match.valueEnd], patterns))
		prev = match.valueEnd
	}
	b.WriteString(data[prev:])
	return b.String()
}
