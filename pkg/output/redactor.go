package output

import "sync"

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

// Redact masks credential-shaped values in data: header values to the end of
// the line, cookie values up to the next cookie, and query values up to the
// next delimiter. Text without a credential-shaped key comes back unchanged
// and costs one lowercase scan.
func (r *Redactor) Redact(data string) string {
	if r == nil || data == "" {
		return data
	}
	r.once.Do(func() {
		keys := make([]string, 0, len(defaultRedactKeys)+len(r.keys))
		if !r.off {
			keys = append(keys, defaultRedactKeys...)
		}
		keys = append(keys, r.keys...)
		r.set = compileRedactPatterns(keys)
	})
	return redactWithSet(data, r.set)
}
