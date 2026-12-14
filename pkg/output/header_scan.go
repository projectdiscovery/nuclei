package output

import "unicode/utf8"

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
		if !ok || i >= len(set.keys) {
			continue
		}
		key := set.keys[i]
		if !headerScanSafeKey(key) {
			// A key the scan cannot handle on its own: an empty key, one holding a
			// byte the scan reads as a value boundary, or one holding whitespace.
			// A key containing a boundary byte can itself span the byte the scan
			// would resume after, which would hide a later occurrence, and a key
			// of whitespace makes the scan walk the same whitespace run again
			// from every byte of it. The regexp built for this key is exact by
			// construction and linear, and a key like this costs nothing worth
			// optimizing for.
			data = set.headers[i].ReplaceAllString(data, `$1***$3`)
			continue
		}
		data = redactHeaderValue(data, key)
	}
	return data
}

// headerScanSafeKey reports whether redactHeaderValue finds every occurrence of
// key in linear time without the regexp fallback.
func headerScanSafeKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if isHeaderValueExcluded(c) {
			return false
		}
		// A key holding whitespace of its own can end right where the run the
		// scan skips before the colon begins, so a body that is mostly
		// whitespace makes the scan walk the same run again from every byte of
		// it. Ordinary header names have no whitespace in them.
		if isRegexSpace(c) {
			return false
		}
	}
	return true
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
			i += nextRuneLen(data[i:])
			continue
		}

		j := i + nameEnd
		for j < len(data) && isRegexSpace(data[j]) {
			j++
		}
		if j >= len(data) || data[j] != ':' {
			i += nextRuneLen(data[i:])
			continue
		}

		valueStart, valueEnd, next, boundary := headerValueRange(data, j+1)
		if valueStart < 0 {
			// Every candidate value for this key ends at the same byte, so
			// nothing between this key and that byte can be a header either.
			// Resuming after it keeps a body full of keys that all fail from
			// being rescanned once per key.
			if boundary > i {
				i = boundary
			} else {
				i += nextRuneLen(data[i:])
			}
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

// nextRuneLen returns how many bytes to skip to reach the next decoded rune. A
// byte that is not valid UTF-8 counts as one rune of its own, so invalid input
// can never make the scan retry inside a multi-byte sequence, where decoding a
// continuation byte would hand back U+FFFD and match a key the regexp cannot.
func nextRuneLen(s string) int {
	_, size := utf8.DecodeRuneInString(s)
	if size <= 0 {
		return 1
	}
	return size
}

// headerValueRange finds the value of a header whose colon ends at colonEnd,
// returning where the value starts, where it ends, where the search for the
// next header continues, and the byte that ended the value.
//
// The regexp it mirrors allows one quote before the value, takes the longest
// whitespace run after the colon that still leaves at least one byte of value,
// and needs the byte after the value to be a quote, a carriage return, a line
// feed or the end of the body. The ampersand ends a value but cannot close one,
// so a value that runs into it is not a header at all, which is what boundary
// reports: the caller resumes after it.
func headerValueRange(data string, colonEnd int) (valueStart, valueEnd, next, boundary int) {
	spaceEnd := colonEnd
	for spaceEnd < len(data) && isRegexSpace(data[spaceEnd]) {
		spaceEnd++
	}

	// The value can start after a quote, right at the end of the whitespace
	// run, or at any whitespace byte before it, in that order of preference:
	// the regexp's \s* is greedy but has to leave a value and a terminator, so
	// it gives whitespace back one byte at a time until it does.
	if spaceEnd < len(data) && (data[spaceEnd] == '"' || data[spaceEnd] == '\'') {
		if vs, ve, nx, ok := headerValueFrom(data, spaceEnd+1); ok {
			return vs, ve, nx, ve
		}
	}
	if vs, ve, nx, ok := headerValueFrom(data, spaceEnd); ok {
		return vs, ve, nx, ve
	}

	// Giving whitespace back one byte at a time only moves where the value
	// starts: every start in the run ends at the same byte, the first one after
	// the colon that a value cannot hold. Find that byte once. The regexp's
	// whitespace run is greedy, so the start it settles on is the first byte
	// after the colon, and only a quote, a carriage return, a line feed or the
	// end of the body there can close the value. Rescanning the suffix per
	// whitespace byte is what made a body of a colon, a long run of spaces and
	// an ampersand cost quadratic time.
	firstExcluded := colonEnd
	for firstExcluded < len(data) && !isHeaderValueExcluded(data[firstExcluded]) {
		firstExcluded++
	}
	if firstExcluded > colonEnd && (firstExcluded == len(data) || isHeaderValueTerminator(data[firstExcluded])) {
		// The start is the last byte the whitespace run can give back: the one
		// before the byte that closes the value, or the last byte of the run
		// when the body ends instead. The value class holds whitespace, so the
		// regexp leaves the final whitespace byte as the value rather than
		// handing it to the run.
		start := spaceEnd - 1
		if firstExcluded < spaceEnd {
			start = firstExcluded - 1
		}
		if start >= colonEnd {
			next = firstExcluded
			if firstExcluded < len(data) {
				next = firstExcluded + 1
			}
			return start, firstExcluded, next, firstExcluded
		}
	}

	return -1, -1, -1, firstExcluded
}

// headerValueFrom reads a value starting at start and reports whether it is a
// value the regexp would accept: at least one byte, closed by a quote, a
// carriage return, a line feed or the end of the body.
func headerValueFrom(data string, start int) (valueStart, valueEnd, next int, ok bool) {
	if start >= len(data) {
		return 0, 0, 0, false
	}
	end := start
	for end < len(data) && !isHeaderValueExcluded(data[end]) {
		end++
	}
	if end == start {
		return 0, 0, 0, false
	}
	if end < len(data) && !isHeaderValueTerminator(data[end]) {
		return 0, 0, 0, false
	}
	next = end
	if end < len(data) {
		next = end + 1
	}
	return start, end, next, true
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
