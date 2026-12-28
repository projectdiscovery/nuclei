package output

import (
	"strings"
	"sync"
)

// Redactor applies the same credential redaction to text that the result
// writer applies to results. A debug dump and a result then cannot disagree
// about what a credential looks like: the same keys, the same shapes, and the
// same -redact and -no-redact meaning.
//
// A nil Redactor redacts nothing, so a caller that has none still works.
type Redactor struct {
	once sync.Once
	keys []string
	off  bool
	set  compiledRedaction
}

// NewRedactor returns a redactor for the user's -redact keys, honouring
// -no-redact the way the writer does: the default keys are dropped when
// noRedact is set, and the user's own keys still apply.
func NewRedactor(keys []string, noRedact bool) *Redactor {
	return &Redactor{keys: keys, off: noRedact}
}

// Masks reports whether key is one of the keys this redactor masks, matched
// case-insensitively. A caller that renders a map itself needs it: a key quoted
// or decorated by a formatter no longer looks like a header, so the value has to
// be masked before the formatter sees it.
func (r *Redactor) Masks(key string) bool {
	if r == nil {
		return false
	}
	r.once.Do(r.compile)
	for _, candidate := range r.set.keysLower {
		if strings.EqualFold(candidate, key) {
			return true
		}
	}
	return false
}

// MaskValues returns a copy of m with the value of every credential-shaped key
// replaced. A formatter that quotes or decorates keys hides them from the text
// patterns, so a caller rendering a map masks it first and formats the copy.
func (r *Redactor) MaskValues(m map[string]interface{}) map[string]interface{} {
	masked := make(map[string]interface{}, len(m))
	for key, value := range m {
		if r.Masks(key) {
			masked[key] = "***"
			continue
		}
		masked[key] = value
	}
	return masked
}

// Redact masks credential-shaped values in data: header values to the end of
// the line, cookie values up to the next cookie, and query values up to the
// next delimiter. Text without a credential-shaped key comes back unchanged
// and costs one lowercase scan.
func (r *Redactor) Redact(data string) string {
	if r == nil || data == "" {
		return data
	}
	r.once.Do(r.compile)
	return redactWithSet(data, r.set)
}

// compile builds the pattern set once, whichever entry point runs first.
func (r *Redactor) compile() {
	keys := make([]string, 0, len(defaultRedactKeys)+len(r.keys))
	if !r.off {
		keys = append(keys, defaultRedactKeys...)
	}
	keys = append(keys, r.keys...)
	r.set = compileRedactPatterns(keys)
}
