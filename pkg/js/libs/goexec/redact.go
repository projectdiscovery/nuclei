package goexec

import "unicode"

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
	runes := []rune(value)
	secretRunes := []rune(secret)
	if len(secretRunes) > len(runes) {
		return value
	}
	var out []rune
	i := 0
	for i < len(runes) {
		if matchFoldAt(runes, secretRunes, i) {
			out = append(out, []rune(redacted)...)
			i += len(secretRunes)
			continue
		}
		out = append(out, runes[i])
		i++
	}
	return string(out)
}

func matchFoldAt(runes, secret []rune, i int) bool {
	if i+len(secret) > len(runes) {
		return false
	}
	for j, r := range secret {
		if other := runes[i+j]; other != r &&
			unicode.ToLower(other) != unicode.ToLower(r) &&
			unicode.ToUpper(other) != unicode.ToUpper(r) {
			return false
		}
	}
	return true
}

func (r *Redactor) Error(err error) string {
	if err == nil {
		return ""
	}
	return r.String(err.Error())
}
