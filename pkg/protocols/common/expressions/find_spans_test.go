package expressions

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/stretchr/testify/require"
)

// legacyFindExpressionSpans is the scan this package used before placeholders
// were recognised as such: for every open marker it tried each later close
// marker as the end of an expression. It is kept here, without the marker cap,
// to check that the scan finds the same expressions.
func legacyFindExpressionSpans(data, openMarker, closeMarker string, base map[string]any) []expressionSpan {
	var spans []expressionSpan

	for offset := 0; ; {
		openIndex := strings.Index(data[offset:], openMarker)
		if openIndex < 0 {
			break
		}

		start := offset + openIndex
		inner := start + len(openMarker)
		offset = inner

		for search := inner; ; {
			closeIndex := stringsutil.IndexAt(data, closeMarker, search)
			if closeIndex < 0 {
				break
			}

			search = closeIndex + len(closeMarker)
			if expression := data[inner:closeIndex]; legacyIsExpression(expression, base) {
				spans = append(spans, expressionSpan{start: start, end: search, expression: expression})
				offset = search

				break
			}
		}
	}

	return spans
}

// legacyIsExpression is the expression test this package used before the
// placeholder fast path: a marker counted as an expression when its text
// contained one of the values it is rendered with, or a helper name.
func legacyIsExpression(data string, base map[string]interface{}) bool {
	if _, ok := base[data]; ok {
		return false
	}

	if !parsesWithoutFunctions(data) {
		_, err := compileExpression(data)

		return err == nil
	}

	for name := range base {
		if stringsutil.ContainsAny(data, name) {
			return true
		}
	}

	return false
}

func spansFor(t *testing.T, data string, base map[string]any) []expressionSpan {
	t.Helper()

	spans, err := findExpressionSpans(data, "{{", "}}", base)
	require.NoError(t, err)

	return spans
}

func TestFindExpressionSpansMatchesLegacyScan(t *testing.T) {
	base := map[string]any{
		"hostname":    "example.com",
		"BaseURL":     "https://example.com",
		"randstr":     "abc",
		"body":        "a}}b",
		"username":    "user",
		"status_code": 200,
	}

	for _, data := range []string{
		"{{hostname}}",
		"{{BaseURL}}/path?x={{randstr}}",
		"{{to_upper('a')}}",
		"{{md5('a}}b')}}",
		"{{concat('{{', '}}')}}",
		"{{hostname}}{{randstr}}{{username}}",
		"{{ hostname }}",
		"{{2+2}}",
		"{{}}",
		"{{hostname",
		"}}{{",
		"{{hostname}}x{{randstr}}",
		"{{status_code}} == 200",
		"{{contains(body, '{{')}}",
		"{{to_lower(username)}}&{{hex_encode('abc')}}",
		"{{hostname}}{{to_lower(username)}}",
		"%7B%7Bhostname%7D%7D",
		"{{hostname}}-{{status_code}}",
		"plain text without markers",
	} {
		t.Run(data, func(t *testing.T) {
			want := legacyFindExpressionSpans(data, "{{", "}}", base)
			got := spansFor(t, data, base)

			require.Equal(t, want, got, "the scan must find the same expressions")
		})
	}
}

// TestFindExpressionSpansRendersEveryExpression covers a text with more
// expressions than the scan's old cap of 250 iterations: every one of them has
// to be rendered.
func TestFindExpressionSpansRendersEveryExpression(t *testing.T) {
	const count = 400

	text := strings.Repeat("{{to_upper('a')}}", count)
	result, err := Evaluate(text, nil)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("A", count), result)
	require.Len(t, spansFor(t, text, nil), count)
}

// TestFindExpressionSpansPlaceholderHeavyText renders a text that is almost
// all placeholders: the scan must not treat the markers after a placeholder as
// candidate expression ends.
func TestFindExpressionSpansPlaceholderHeavyText(t *testing.T) {
	const count = 500

	base := map[string]any{"hostname": "example.com"}
	text := strings.Repeat("{{hostname}}", count)

	require.Empty(t, spansFor(t, text, base))

	result, err := Evaluate(text, base)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("example.com", count), result)
}

func TestIsPlaceholderName(t *testing.T) {
	for name, want := range map[string]bool{
		"hostname":    true,
		"custom_var":  true,
		"BaseURL":     true,
		"status_code": true,
		"2":           true,
		"":            false,
		"host name":   false,
		"a+b":         false,
		"a-b":         false,
		"a.b":         false,
		"to_upper":    false, // a helper name is not a placeholder
		"rand_int":    false, // nor is a helper name a template can call
		"'literal'":   false,
	} {
		require.Equal(t, want, isPlaceholderName(name), "isPlaceholderName(%q)", name)
	}
}

func TestIsExpressionReadsOnlyGivenValues(t *testing.T) {
	base := map[string]any{"hostname": "example.com", "status_code": 200}

	require.True(t, isExpression("to_lower(hostname)", base), "a helper call is an expression")
	require.True(t, isExpression("status_code == 200", base), "a comparison over given values is an expression")
	require.False(t, isExpression("hostname", base), "a value name is a placeholder")
	require.False(t, isExpression("2+2", base), "a literal is not an expression")
	require.False(t, isExpression("unknown", base), "a name the render was not given is not an expression")
	require.False(t, isExpression("unknown+1", base), "an expression over unknown names is not an expression")
}

// TestCompileExpressionReusesFailedParse covers a source that cannot name a
// helper: its failure is the same on every attempt, so it is parsed once.
func TestCompileExpressionReusesFailedParse(t *testing.T) {
	const source = `hostname}}/path?x={{randstr`

	first, err := compileExpression(source)
	require.Error(t, err)
	require.Nil(t, first)

	second, err2 := compileExpression(source)
	require.Error(t, err2)
	require.Nil(t, second)
	require.Same(t, err, err2, "a repeated failure should reuse the parse error")
}

// TestFailedParseCacheSkipsHelperSources covers a source that names a helper:
// its outcome depends on what is registered, so it is parsed every time.
func TestFailedParseCacheSkipsHelperSources(t *testing.T) {
	const name = "parse_cache_never_registered"
	source := name + `('x')`

	_, err := compileExpression(source)
	require.Error(t, err)

	_, ok := failedParseCache.load(source)
	require.False(t, ok, "a source that names a helper must not have its failure cached")

	dsl.HelperFunctions[name] = func(args ...interface{}) (interface{}, error) { return "ok", nil }
	t.Cleanup(func() {
		delete(dsl.HelperFunctions, name)
		// The successful parse of this source must not outlive the helper, or a
		// repeated run of the test finds it cached and the first parse succeeds.
		compiledCache.entries.Delete(source)
	})

	compiled, err := compileExpression(source)
	require.NoError(t, err, "the helper is registered now, so the source compiles")
	require.NotNil(t, compiled)
}

func BenchmarkEvaluatePlaceholderHeavy(b *testing.B) {
	base := map[string]any{"BaseURL": "https://example.com", "hostname": "example.com", "randstr": "abc"}
	text := "GET {{BaseURL}}/a/{{hostname}}/b?x={{randstr}}&y={{hostname}}&z={{randstr}} HTTP/1.1\r\nHost: {{hostname}}\r\nAccept: */*\r\n"

	b.ReportAllocs()
	for b.Loop() {
		if _, err := Evaluate(text, base); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEvaluateExpressionHeavy(b *testing.B) {
	base := map[string]any{"username": "user", "password": "pass", "randstr": "abc"}
	text := `{"a":"{{to_lower(username)}}","b":"{{md5(password)}}","c":"{{concat(username, randstr)}}","d":"{{len(password)}}"}`

	b.ReportAllocs()
	for b.Loop() {
		if _, err := Evaluate(text, base); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEvaluatePlaceholderHeavyScaling(b *testing.B) {
	base := map[string]any{"hostname": "example.com"}
	for _, count := range []int{10, 100, 1000} {
		text := strings.Repeat("{{hostname}}", count)
		b.Run(fmt.Sprintf("placeholders-%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Evaluate(text, base); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkContainsUnresolvedVariablesMarkers(b *testing.B) {
	request := "POST /api/{{path}}?q={{randstr}} HTTP/1.1\r\nHost: {{hostname}}\r\nContent-Type: application/json\r\n\r\n{\"a\":\"{{username}}\",\"b\":\"{{password}}\"}"

	b.ReportAllocs()
	for b.Loop() {
		_ = ContainsUnresolvedVariables(request)
	}
}

func BenchmarkHasLiteralsOnly(b *testing.B) {
	for b.Loop() {
		_ = hasLiteralsOnly("to_lower(username)")
	}
}

// TestFindExpressionSpansEmptyMarkers covers an empty marker: it delimits
// nothing, and the scan must return instead of staying on the same position.
func TestFindExpressionSpansEmptyMarkers(t *testing.T) {
	done := make(chan []string, 1)
	go func() {
		done <- FindExpressions("{{hostname}}", "", "}}", nil)
	}()

	select {
	case got := <-done:
		require.Empty(t, got)
	case <-time.After(5 * time.Second):
		t.Fatal("an empty open marker must not keep the scan running")
	}

	require.Empty(t, FindExpressions("{{hostname}}", "{{", "", nil), "an empty close marker delimits nothing either")
	spans, err := findExpressionSpans("{{hostname}}", "", "", nil)
	require.NoError(t, err)
	require.Empty(t, spans)
}

// TestFindExpressionSpansBoundsCandidateParses covers a text whose markers
// never close into an expression: the scan tries a bounded number of close
// markers per open marker, so the text renders instead of parsing every later
// marker for every opener.
func TestFindExpressionSpansBoundsCandidateParses(t *testing.T) {
	text := strings.Repeat("{{(}}", 10) + "{{to_upper('a')}}"

	done := make(chan struct{})
	var result string
	var err error

	go func() {
		defer close(done)
		result, err = Evaluate(text, nil)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a text with markers that never close must not keep the scan running")
	}

	require.NoError(t, err)
	require.Contains(t, result, "A", "the expression after the run of bad markers still renders")
}

// TestFindExpressionSpansFindsExpressionAfterCandidates covers the bound: a
// marker whose expression closes within the candidates is still found.
func TestFindExpressionSpansFindsExpressionAfterCandidates(t *testing.T) {
	text := strings.Repeat("}}", maxExpressionCandidates-2) + "{{to_upper('a')}}"

	spans, err := findExpressionSpans(text, "{{", "}}", nil)
	require.NoError(t, err)
	require.Len(t, spans, 1)
	require.Equal(t, "to_upper('a')", spans[0].expression)
}

// TestFindExpressionSpansBoundsScanWork covers the whole-text budget: a long run
// of markers that never close is read in bounded time, and the scan after it
// still finds the expressions of a normal text.
func TestFindExpressionSpansBoundsScanWork(t *testing.T) {
	text := strings.Repeat("{{(}}", 5000)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = Evaluate(text, nil)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a text of markers that never close must not keep the scan running")
	}

	// The budget is spent on the run above; a template still renders.
	result, err := Evaluate(strings.Repeat("{{to_upper('a')}}", 100), nil)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("A", 100), result)
}

// TestFindExpressionSpansStopsWhenNoCloserRemains covers a text of open markers
// with nothing to close them: the scan ends on the first one instead of
// searching the same suffix for every opener.
func TestFindExpressionSpansStopsWhenNoCloserRemains(t *testing.T) {
	text := strings.Repeat("{{", 20000)

	done := make(chan struct{})
	go func() {
		defer close(done)
		spans, err := findExpressionSpans(text, "{{", "}}", nil)
		require.NoError(t, err)
		require.Empty(t, spans)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a text without a close marker must end the scan")
	}
}

// TestFindExpressionSpansReachesExpressionAfterQuotedClosers covers an
// expression whose own string literal holds more close markers than the
// per-marker bound would allow if they were counted: the valid end is found.
func TestFindExpressionSpansReachesExpressionAfterQuotedClosers(t *testing.T) {
	text := "{{to_upper('" + strings.Repeat("}}", maxExpressionCandidates+1) + "a')}}"

	spans, err := findExpressionSpans(text, "{{", "}}", nil)
	require.NoError(t, err)
	require.Len(t, spans, 1)
	require.Equal(t, "to_upper('"+strings.Repeat("}}", maxExpressionCandidates+1)+"a')", spans[0].expression)
}

// TestFindExpressionSpansLongExpression covers an expression longer than a
// template is expected to write but well inside what payload helper calls reach:
// a 3 KB hex_decode has to render rather than go out as literal text.
func TestFindExpressionSpansLongExpression(t *testing.T) {
	payload := strings.Repeat("ab", 1500)
	text := "x{{hex_decode('" + payload + "')}}y"

	result, err := Evaluate(text, nil)
	require.NoError(t, err)
	require.NotContains(t, result, "{{", "a long expression must render")
	require.True(t, strings.HasPrefix(result, "x") && strings.HasSuffix(result, "y"))
}

// TestFindExpressionSpansMoreExpressionsThanTheBudget covers a text with more
// expressions than the scan budget: every one of them renders, because a
// candidate that parses is not a marker that failed to close.
func TestFindExpressionSpansMoreExpressionsThanTheBudget(t *testing.T) {
	const count = maxScanCandidates + 1

	text := strings.Repeat("{{to_upper('a')}}", count)
	result, err := Evaluate(text, nil)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("A", count), result)
}

func TestFindExpressionSpansDoesNotSpendBudgetOnKnownNonIdentifierKeys(t *testing.T) {
	text := strings.Repeat("{{sample-key}}", 128) + "{{to_upper('a')}}"
	result, err := Evaluate(text, map[string]any{"sample-key": "x"})
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("x", 128)+"A", result)
}

func TestFindExpressionSpansRespectsQuotedAndBracketedDelimiters(t *testing.T) {
	for _, text := range []string{`{{to_upper("x\"}}y")}}`, `{{to_upper([x'"}}y])}}`} {
		spans, err := findExpressionSpans(text, "{{", "}}", nil)
		require.NoError(t, err)
		require.Len(t, spans, 1, text)
		require.Equal(t, text[2:len(text)-2], spans[0].expression)
	}
}

// TestFindExpressionSpansReportsAnExpressionPastTheWindow covers the length
// bound: a candidate that closes past maxExpressionLen is refused with an error
// rather than left in the text, because a render that left it there would send
// its markers to the target and nothing would report it.
func TestFindExpressionSpansReportsAnExpressionPastTheWindow(t *testing.T) {
	text := "{{len('" + strings.Repeat("a", maxExpressionLen) + "')}}"

	result, err := Evaluate(text, nil)
	require.ErrorIs(t, err, ErrExpressionTooLong)
	require.Equal(t, text, result, "a refused render returns the data unchanged")

	// just inside the window the same expression renders
	inside := maxExpressionLen - 64
	result, err = Evaluate("{{len('"+strings.Repeat("a", inside)+"')}}", nil)
	require.NoError(t, err)
	require.Equal(t, strconv.Itoa(inside), result)

	// an opener with no closer at all is not a long expression: there is
	// nothing it refused to read
	unclosed := "{{" + strings.Repeat("a", maxExpressionLen+64)
	result, err = Evaluate(unclosed, nil)
	require.NoError(t, err)
	require.Equal(t, unclosed, result)
}

// TestFindExpressionSpansBoundsAQuotedCandidate covers a candidate that parses
// but is not an expression the scan accepts, with the text reopened after it: the
// scan used to search the remaining suffix again for every overlapping open
// marker inside the quoted run.
func TestFindExpressionSpansBoundsAQuotedCandidate(t *testing.T) {
	text := "{{'" + strings.Repeat("{{", 200000) + "'}}"

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := findExpressionSpans(text, "{{", "}}", nil)
		require.NoError(t, err)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the scan did not finish: a quoted candidate still rescans the suffix for every open marker inside it")
	}
}
