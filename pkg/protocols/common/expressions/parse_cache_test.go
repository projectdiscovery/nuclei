package expressions

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
)

func TestCompileExpressionReusesParse(t *testing.T) {
	const source = `to_upper('parse-cache-reuse')`

	first, err := compileExpression(source)
	require.NoError(t, err)

	second, err := compileExpression(source)
	require.NoError(t, err)
	require.Same(t, first, second, "a repeated source should reuse the parsed expression")

	result, err := second.Evaluate(nil)
	require.NoError(t, err)
	require.Equal(t, "PARSE-CACHE-REUSE", result)
}

func TestCompileExpressionDoesNotCacheFailures(t *testing.T) {
	const name = "parse_cache_late_helper"
	source := name + `('x')`

	_, err := compileExpression(source)
	require.Error(t, err, "an unregistered helper should not compile")

	dsl.HelperFunctions[name] = func(args ...interface{}) (interface{}, error) { return "ok", nil }
	t.Cleanup(func() {
		delete(dsl.HelperFunctions, name)
		// The successful parse of this source must not outlive the helper, or a
		// repeated run of the test finds it cached and the first parse succeeds.
		compiledCache.entries.Delete(source)
	})

	compiled, err := compileExpression(source)
	require.NoError(t, err, "a helper registered after a failed parse must compile")

	result, err := compiled.Evaluate(nil)
	require.NoError(t, err)
	require.Equal(t, "ok", result)
}

func TestParsesWithoutFunctions(t *testing.T) {
	require.True(t, parsesWithoutFunctions(`1 + 2`))
	require.True(t, parsesWithoutFunctions(`1 + 2`), "cached answer must match")
	require.False(t, parsesWithoutFunctions(`to_upper('a')`))
	require.False(t, parsesWithoutFunctions(`to_upper('a')`), "cached answer must match")
}

// TestClassifySkipsPlainParseForHelperCall covers a helper call: the compiled
// expression already shows its function token, so classification does not parse
// it a second time with the plain parser.
func TestClassifySkipsPlainParseForHelperCall(t *testing.T) {
	const source = `to_upper('classify-skip-plain-parse')`
	plainParseCache.entries.Delete(source)
	t.Cleanup(func() { plainParseCache.entries.Delete(source) })

	isExpr, parsed := classifyExpression(source, nil)
	require.True(t, isExpr)
	require.True(t, parsed)

	_, ok := plainParseCache.load(source)
	require.False(t, ok, "a helper call must not be parsed a second time by the plain parser")
}

func TestEvaluateConcurrentWithSharedParse(t *testing.T) {
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				name := fmt.Sprintf("w%d-%d", worker, i)
				got, err := Evaluate(`{{concat(to_lower(name), '-', hex_encode('abc'))}}`, map[string]interface{}{"name": name})
				if err != nil || got != name+"-616263" {
					t.Errorf("unexpected result %q: %v", got, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestEvaluateDoesNotCacheInlinedValues(t *testing.T) {
	body := strings.Repeat("A", 64*1024)
	for i := range 20 {
		value := fmt.Sprintf("%s-%d", body, i)
		_, err := Evaluate(`{{md5('{{body}}')}}`, map[string]interface{}{"body": value})
		require.NoError(t, err)
	}

	compiledCache.entries.Range(func(key, _ any) bool {
		require.LessOrEqual(t, len(key.(string)), maxCachedSourceLen, "a source with an inlined value must not be cached")
		return true
	})
}

func TestBoundedCacheClearsWhenFull(t *testing.T) {
	var cache boundedCache[int]
	for i := range parseCacheEntries + 10 {
		cache.store(fmt.Sprint(i), i)
	}

	entries := 0
	cache.entries.Range(func(_, _ any) bool { entries++; return true })
	require.LessOrEqual(t, entries, parseCacheEntries)

	value, ok := cache.load(fmt.Sprint(parseCacheEntries + 9))
	require.True(t, ok, "the latest entry must survive a clear")
	require.Equal(t, parseCacheEntries+9, value)
}

func BenchmarkEvaluateRepeatedRequestTemplateParallel(b *testing.B) {
	values := map[string]interface{}{"BaseURL": "https://example.com", "Hostname": "example.com"}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := Evaluate(`{{BaseURL}}/path?id={{base64(to_lower(Hostname))}}&x={{md5('static')}}`, values); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkEvaluateRepeatedRequestTemplate(b *testing.B) {
	values := map[string]interface{}{"BaseURL": "https://example.com", "Hostname": "example.com"}
	b.ReportAllocs()
	for b.Loop() {
		got, err := Evaluate(`{{BaseURL}}/path?id={{base64(to_lower(Hostname))}}&x={{md5('static')}}`, values)
		if err != nil || got == "" {
			b.Fatalf("unexpected result %q: %v", got, err)
		}
	}
}

// TestCompileExpressionDoesNotRetainTheRequestBuffer guards the cache's
// retention: a marker cut out of a request buffer shares that buffer's storage,
// and the cache keeps the key and the parsed expression for the life of the
// process, so caching the marker as it arrives would pin the whole request.
func TestCompileExpressionDoesNotRetainTheRequestBuffer(t *testing.T) {
	freed := make(chan struct{})

	func() {
		buf := make([]byte, 1<<16)
		const expr = "abc + def"
		copy(buf, expr)
		marker := unsafe.String(&buf[0], len(expr))

		_, err := compileExpression(marker)
		require.NoError(t, err)

		runtime.SetFinalizer(&buf[0], func(*byte) { close(freed) })
	}()

	deadline := time.After(5 * time.Second)
	for {
		runtime.GC()
		select {
		case <-freed:
			return
		case <-deadline:
			t.Fatal("the cached parse kept the request buffer alive")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestParsesWithoutFunctionsDoesNotRetainTheRequestBuffer covers the plain-parse
// cache, which classifyExpression fills for a marker that carries no helper call.
// Its key is held for the life of the process, so storing the caller's substring
// would pin the request the marker came from.
func TestParsesWithoutFunctionsDoesNotRetainTheRequestBuffer(t *testing.T) {
	freed := make(chan struct{})

	func() {
		buf := make([]byte, 1<<16)
		copy(buf, "abc + def")
		marker := unsafe.String(&buf[0], len("abc + def"))

		require.True(t, parsesWithoutFunctions(marker))

		runtime.SetFinalizer(&buf[0], func(*byte) { close(freed) })
	}()

	deadline := time.After(5 * time.Second)
	for {
		runtime.GC()
		select {
		case <-freed:
			return
		case <-deadline:
			t.Fatal("the plain-parse cache kept the request buffer alive")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
