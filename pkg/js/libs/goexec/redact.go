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
	secretRunes := []rune(secret)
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

// matchFoldAt reports whether secret matches value at byte offset i and, when
// it does, the offset right after the match.
func matchFoldAt(value string, i int, secret []rune) (int, bool) {
	for _, r := range secret {
		if i >= len(value) {
			return 0, false
		}
		other, width := utf8.DecodeRuneInString(value[i:])
		// A malformed byte decodes to U+FFFD with width 1. It is not the
		// character U+FFFD, so it must not match a secret that holds one.
		if other == utf8.RuneError && width == 1 {
			return 0, false
		}
		if other != r &&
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
