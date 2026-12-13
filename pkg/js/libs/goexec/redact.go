package goexec

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const redacted = "[REDACTED]"

// Redactor removes credential material before data is returned to JavaScript.
type Redactor struct {
	secrets []string
}

func newRedactor(auth *Auth, extra ...string) *Redactor {
	secrets := []string{}
	if auth != nil {
		secrets = append(secrets, auth.secrets()...)
	}
	secrets = append(secrets, extra...)
	return &Redactor{secrets: compactStrings(secrets)}
}

// String redacts every known secret from value.
func (r *Redactor) String(value string) string {
	if r == nil || value == "" {
		return value
	}
	out := value
	for _, secret := range r.secrets {
		if secret == "" {
			continue
		}
		out = redactFold(out, secret)
	}
	return out
}

// redactFold replaces every occurrence of secret in value regardless of
// case. Exact, all-lower and all-upper replacements miss a credential echoed
// with different interior casing (a login banner writing "S3cReT" for the
// "s3cret" password), which would leak it into template-visible output. The
// comparison folds rune by rune with simple case mapping, so multi-rune
// folds such as ß/SS are not treated as equal.
func redactFold(value, secret string) string {
	secretRunes := decodeSecret(secret)
	// Only the matched spans are rewritten and every other byte is copied as
	// is: converting the whole value to runes would turn output that is not
	// valid UTF-8 into U+FFFD even when nothing matches. The builder is only
	// started on the first match, so a value without a match is returned as is.
	var out strings.Builder
	matched := false
	last := 0
	for i := 0; i < len(value); {
		if end, ok := matchFoldAt(value, i, secretRunes); ok {
			out.WriteString(value[last:i])
			out.WriteString(redacted)
			matched = true
			i, last = end, end
			continue
		}
		_, width := utf8.DecodeRuneInString(value[i:])
		i += width
	}
	if !matched {
		return value
	}
	out.WriteString(value[last:])
	return out.String()
}

// malformedUnit stands for one byte that is not valid UTF-8. It is negative,
// so it never equals a real rune, and it keeps the byte it came from.
func malformedUnit(b byte) rune {
	return -1 - rune(b)
}

// decodeSecret splits secret into runes, keeping each malformed byte as its
// own unit instead of turning it into U+FFFD.
func decodeSecret(secret string) []rune {
	units := make([]rune, 0, len(secret))
	for i := 0; i < len(secret); {
		r, width := utf8.DecodeRuneInString(secret[i:])
		if r == utf8.RuneError && width == 1 {
			r = malformedUnit(secret[i])
		}
		units = append(units, r)
		i += width
	}
	return units
}

// matchFoldAt reports whether secret matches value at byte offset i and, when
// it does, the offset right after the match.
func matchFoldAt(value string, i int, secret []rune) (int, bool) {
	for _, r := range secret {
		if i >= len(value) {
			return 0, false
		}
		other, width := utf8.DecodeRuneInString(value[i:])
		if other == utf8.RuneError && width == 1 {
			other = malformedUnit(value[i])
		}
		// A malformed byte only matches the same malformed byte. It is not
		// the character U+FFFD that a decoded invalid byte would turn into.
		if other < 0 || r < 0 {
			if other != r {
				return 0, false
			}
		} else if other != r &&
			unicode.ToLower(other) != unicode.ToLower(r) &&
			unicode.ToUpper(other) != unicode.ToUpper(r) {
			return 0, false
		}
		i += width
	}
	return i, true
}

func (r *Redactor) Error(err error) string {
	if err == nil {
		return ""
	}
	return r.String(err.Error())
}
