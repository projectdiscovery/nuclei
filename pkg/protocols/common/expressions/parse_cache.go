package expressions

import (
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/projectdiscovery/govaluate"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
)

const (
	// parseCacheEntries bounds how many sources each cache holds. Template
	// expressions repeat on every request and target, so the working set is
	// small; a full cache is cleared and refills with what is still in use.
	parseCacheEntries = 4096

	// maxCachedSourceLen keeps sources carrying large inlined values, such as
	// a response body, out of the cache. Those change on every call, so caching
	// them would only pin memory.
	maxCachedSourceLen = 1024
)

// boundedCache is a concurrent map with lock-free reads. Expressions are
// looked up from every scan goroutine, so reads must not contend on a lock.
type boundedCache[V any] struct {
	entries sync.Map
	size    atomic.Int64
}

func (c *boundedCache[V]) load(key string) (V, bool) {
	value, ok := c.entries.Load(key)
	if !ok {
		var zero V
		return zero, false
	}
	return value.(V), true
}

func (c *boundedCache[V]) store(key string, value V) {
	if _, loaded := c.entries.Load(key); loaded {
		return
	}

	if c.size.Add(1) > parseCacheEntries {
		c.entries.Clear()
		c.size.Store(0)
	}

	c.entries.Store(key, value)
}

var (
	// compiledCache holds expressions parsed with the DSL helper functions.
	// Only successful parses are stored: helpers can be registered at runtime,
	// so a failure now may succeed later.
	compiledCache boundedCache[*govaluate.EvaluableExpression]

	// plainParseCache holds whether a source parses without any helper
	// functions. That outcome does not depend on runtime state.
	plainParseCache boundedCache[bool]

	// failedParseCache holds the parse error of a source that cannot name a
	// helper, and so fails the same way whatever is registered later. Template
	// text asks about the same candidates on every render, so the error is
	// reused instead of parsed again.
	failedParseCache boundedCache[error]
)

// compileExpression parses source with the DSL helper functions, reusing a
// previous parse of the same source. A parsed expression is immutable and safe
// to evaluate from several goroutines.
func compileExpression(source string) (*govaluate.EvaluableExpression, error) {
	// A template's variable values reach this without going through
	// evaluateExpression, so the limits are checked here as well.
	if err := CheckExpressionLimits(source); err != nil {
		return nil, err
	}

	cacheable := len(source) <= maxCachedSourceLen
	if cacheable {
		if cached, ok := compiledCache.load(source); ok {
			return cached, nil
		}

		if !mayNameHelper(source) {
			if failed, ok := failedParseCache.load(source); ok {
				return nil, failed
			}
		}
	}

	// The caller's source is usually a slice of a larger request buffer, and the
	// cache keeps the key and the parsed expression for the life of the process,
	// so a copy is kept instead of the whole buffer.
	if cacheable {
		source = cloneForCache(source)
	}

	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(source, dsl.HelperFunctions)
	if err != nil {
		if cacheable && !mayNameHelper(source) {
			failedParseCache.store(source, err)
		}

		return nil, err
	}

	if cacheable {
		compiledCache.store(source, compiled)
	}

	return compiled, nil
}

// cloneForCache copies a source that is about to be stored. A short marker cut
// out of a large request keeps that request's whole buffer alive through the
// substring, and the cache would hold it for the life of the process.
//
//go:noinline
func cloneForCache(source string) string {
	if len(source) == 0 {
		return ""
	}
	// an explicit copy rather than strings.Clone: the result is stored, so the
	// allocation has to happen, and the compiler is free to fold a helper whose
	// result it can see through.
	buffer := make([]byte, len(source))
	copy(buffer, source)
	return unsafe.String(unsafe.SliceData(buffer), len(buffer))
}

// mayNameHelper reports whether source contains a call, and so can name a
// helper that is registered while the scan runs. A source that cannot is
// parsed the same way on every attempt.
func mayNameHelper(source string) bool {
	return strings.ContainsRune(source, '(')
}

// accessorRoots returns the root name of each accessor an expression reads,
// such as obj for obj.Field. The accessor's full path is kept by the parser, so
// the root is the value the render has to hold for the accessor to resolve.
func accessorRoots(compiled *govaluate.EvaluableExpression) []string {
	var roots []string
	for _, token := range compiled.Tokens() {
		if token.Kind != govaluate.ACCESSOR {
			continue
		}
		path, ok := token.Value.([]string)
		if !ok || len(path) == 0 {
			continue
		}
		roots = append(roots, path[0])
	}
	return roots
}

// parsesWithoutFunctions reports whether source is a valid expression that
// needs no helper functions.
func parsesWithoutFunctions(source string) bool {
	// A source past the limits is not parsed at all: the planner would either
	// refuse it or take the scan down, and both answers are "not an expression".
	if err := CheckExpressionLimits(source); err != nil {
		return false
	}

	cacheable := len(source) <= maxCachedSourceLen
	if cacheable {
		if ok, found := plainParseCache.load(source); found {
			return ok
		}
	}

	if cacheable {
		// The parser keeps what it reads: its own caches hold the names it found,
		// as slices of this source. The source is usually a slice of a much larger
		// request buffer, so the copy is taken before it is parsed and stored.
		source = cloneForCache(source)
	}
	_, err := govaluate.NewEvaluableExpression(source)
	ok := err == nil

	if cacheable {
		plainParseCache.store(source, ok)
	}

	return ok
}
