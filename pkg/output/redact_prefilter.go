package output

import (
	"bytes"
	"strings"
	"sync"
)

// maxRedactScratchBytes bounds the buffers kept for reuse between results. A
// response larger than this is lowercased in a fresh buffer and the pooled one
// is left as it was: keeping megabytes of scratch alive for the next result
// would cost more memory than the copy it saves.
const maxRedactScratchBytes = 1 << 20

// redactScratchPool holds the buffers redaction lowercases a body into. The
// lowercased copy is only ever read inside one call, so a buffer can be reused
// as soon as the call returns, and a scan writing thousands of results reuses
// one buffer instead of allocating a copy of every response.
var redactScratchPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, 8<<10)
		return &buf
	},
}

// markPresent sets, for each key, whether that key can occur in data, and
// reports whether any of them can. Every redaction match begins with the key's
// literal text, so a key that is absent cannot match and its regexes do not
// have to run.
//
// The comparison is done on a lowercased copy of the data. For ASCII data the
// copy is folded into a pooled scratch buffer, which allocates nothing per
// result; a response containing any non-ASCII byte takes the Unicode-lowercase
// path, because strings.ToLower folds characters that byte-wise folding does
// not, and a prefilter must never miss a key the regexes would have matched.
func (c compiledRedaction) markPresent(data string, present []bool) bool {
	if isASCII(data) {
		bufPtr := redactScratchPool.Get().(*[]byte)
		defer redactScratchPool.Put(bufPtr)

		lower := lowerASCIIIntoPooled(bufPtr, data)

		any := false
		for i := range c.keysLower {
			present[i] = !isASCII(c.keysLower[i]) || bytes.Contains(lower, c.keysBytes[i])
			any = any || present[i]
		}
		return any
	}

	lower := strings.ToLower(data)
	longS := strings.ContainsRune(lower, 'ſ')
	any := false
	for i, key := range c.keysLower {
		present[i] = !isASCII(key) || strings.Contains(lower, key) || (longS && strings.ContainsRune(key, 's'))
		any = any || present[i]
	}
	return any
}

// lowerASCIIIntoPooled lowercases data into the pooled buffer, growing the
// buffer when it is too small, and returns the lowercased bytes. The buffer is
// left holding the lowercased data so the next call can reuse it.
func lowerASCIIIntoPooled(bufPtr *[]byte, data string) []byte {
	buf := *bufPtr
	if cap(buf) < len(data) {
		if len(data) > maxRedactScratchBytes {
			return lowerASCIIInto(make([]byte, len(data)), data)
		}
		buf = make([]byte, len(data))
		*bufPtr = buf
	}
	return lowerASCIIInto(buf[:cap(buf)], data)
}

// lowerASCIIInto writes the ASCII-lowercased form of data into dst, which must
// be at least len(data) bytes long, and returns the written prefix. It folds
// only A-Z: callers use it on data that contains no other bytes.
func lowerASCIIInto(dst []byte, data string) []byte {
	dst = dst[:len(data)]
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return dst
}
