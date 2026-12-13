package output

// redactHeaderValues masks the value of every occurrence of a redacted key that
// appears as a header, for each key the presence check found in the body.
//
// It replaces one regexp pass per key,
// `(?i)(KEY\s*:\s*["']?)([^"'&\r\n]+)(["'\r\n]|$)`, with a scan that answers
// the same question: find the key anywhere in the body under the same Unicode
// folding, allow whitespace before and after the colon, allow one quote before
// the value, and end the value at a quote, an ampersand, a carriage return or a
// line feed, with the quote, carriage return or line feed kept and the
// ampersand meaning the whole thing was not a header after all.
func redactHeaderValues(data string, set compiledRedaction, present []bool) string {
	for i, ok := range present {
		if !ok || i >= len(set.keysLower) {
			continue
		}
		data = redactHeaderValue(data, set.keysLower[i])
	}
	return data
}

// redactHeaderValue masks the value of one key's header occurrences in data.
func redactHeaderValue(data, key string) string {
	if key == "" {
		return data
	}

	var out []byte
	prev := 0
	changed := false

	for i := 0; i < len(data); {
		nameEnd := matchFoldPrefix(data[i:], key)
		if nameEnd == 0 {
			i++
			continue
		}

		j := i + nameEnd
		for j < len(data) && isRegexSpace(data[j]) {
			j++
		}
		if j >= len(data) || data[j] != ':' {
			i++
			continue
		}
		j++
		colonEnd := j

		valueStart, valueEnd, next := headerValueRange(data, colonEnd)
		if valueStart < 0 {
			i++
			continue
		}

		if !changed {
			out = make([]byte, 0, len(data)+8)
			changed = true
		}
		out = append(out, data[prev:valueStart]...)
		out = append(out, "***"...)
		out = append(out, data[valueEnd:next]...)
		prev = next
		i = next
	}

	if !changed {
		return data
	}
	out = append(out, data[prev:]...)
	return string(out)
}

// headerValueRange finds the value of a header whose colon ends at colonEnd,
// returning where the value starts, where it ends and where the search for the
// next header continues.
//
// The regexp it mirrors takes the longest whitespace run after the colon that
// still leaves at least one byte of value and a valid terminator, and prefers
// to take a quote along with that whitespace, so the candidates are tried from
// the farthest whitespace position back towards the colon.
func headerValueRange(data string, colonEnd int) (valueStart, valueEnd, next int) {
	spaceEnd := colonEnd
	for spaceEnd < len(data) && isRegexSpace(data[spaceEnd]) {
		spaceEnd++
	}

	try := func(start int) bool {
		if start >= len(data) {
			return false
		}
		end := start
		for end < len(data) && !isHeaderValueExcluded(data[end]) {
			end++
		}
		if end == start {
			return false
		}
		if end < len(data) && !isHeaderValueTerminator(data[end]) {
			return false
		}
		valueStart, valueEnd = start, end
		next = end
		if end < len(data) {
			next = end + 1
		}
		return true
	}

	for start := spaceEnd; start >= colonEnd; start-- {
		if start < len(data) && (data[start] == '"' || data[start] == '\'') {
			if try(start + 1) {
				return valueStart, valueEnd, next
			}
		}
		if try(start) {
			return valueStart, valueEnd, next
		}
	}
	return -1, -1, -1
}

// isHeaderValueExcluded reports whether c ends a header value: the regexp's
// value class is [^"'&\r\n].
func isHeaderValueExcluded(c byte) bool {
	return c == '"' || c == '\'' || c == '&' || c == '\r' || c == '\n'
}

// isHeaderValueTerminator reports whether c can be the character that closes a
// header value, which the regexp writes as ["'\r\n]. The ampersand is not one
// of them, so a value that runs into an ampersand is not a header.
func isHeaderValueTerminator(c byte) bool {
	return c == '"' || c == '\'' || c == '\r' || c == '\n'
}
