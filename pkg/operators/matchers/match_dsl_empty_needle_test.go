package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// compileDSLMatcher compiles a DSL matcher with the given condition and
// polarity, so a test can state what the template wrote rather than how the
// matcher stores it.
func compileDSLMatcher(t *testing.T, condition string, negative bool, expressions ...string) *Matcher {
	t.Helper()

	matcher := &Matcher{
		Type:      MatcherTypeHolder{MatcherType: DSLMatcher},
		DSL:       expressions,
		Condition: condition,
		Negative:  negative,
	}
	require.NoError(t, matcher.CompileMatchers())

	return matcher
}

// TestMatchDSLEmptyNeedleDoesNotMatch covers a marker inside a DSL string
// literal that rendered to the empty string. contains(body, "") and regex("") are
// true for every response, so such an expression cannot decide a match: before
// this guard it turned a real check into an always-true one whenever the value
// it read happened to be empty.
func TestMatchDSLEmptyNeedleDoesNotMatch(t *testing.T) {
	data := map[string]interface{}{"body": "nothing to see here", "empty": ""}

	for _, expression := range []string{
		`contains(body, '{{empty}}')`,
		`contains(tolower(body), '{{empty}}')`,
		`regex('{{empty}}', body)`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "an empty needle must not match every response")
		})
	}
}

// TestMatchDSLEmptyNeedleCondition covers how the guard combines with other
// expressions: it is not a check, so it is skipped under or and it fails the
// matcher under and.
func TestMatchDSLEmptyNeedleCondition(t *testing.T) {
	data := map[string]interface{}{"body": "hello", "empty": "", "status": 200}

	or := compileDSLMatcher(t, "or", false, `contains(body, '{{empty}}')`, `contains(body, 'hello')`)
	require.True(t, or.MatchDSL(data), "or must still match on the expression that is a check")

	and := compileDSLMatcher(t, "and", false, `contains(body, '{{empty}}')`, `contains(body, 'hello')`)
	require.False(t, and.MatchDSL(data), "and cannot be satisfied by an expression that is not a check")

	onlyEmpty := compileDSLMatcher(t, "and", false, `contains(body, '{{empty}}')`)
	require.False(t, onlyEmpty.MatchDSL(data))
}

// TestMatchDSLEmptyNeedleNegatedExpressionKeepsOldMeaning covers the negative
// form written in the expression itself. The guard skips the expression instead
// of evaluating it, and the matcher still does not match: !contains(body, "") is
// false for every response, so the answer is the one it had before the guard.
func TestMatchDSLEmptyNeedleNegatedExpressionKeepsOldMeaning(t *testing.T) {
	data := map[string]interface{}{"body": "nothing to see here", "empty": ""}

	matcher := compileDSLMatcher(t, "or", false, `!contains(body, '{{empty}}')`)
	require.False(t, matcher.MatchDSL(data), "the negated form keeps its old meaning")
}

// TestMatchDSLNonEmptyNeedleUnchanged covers values that always render: a helper
// or a real value leaves the expression a real check, and it decides as it did
// before the guard.
func TestMatchDSLNonEmptyNeedleUnchanged(t *testing.T) {
	data := map[string]interface{}{
		"body":  "hello world",
		"empty": "",
		"name":  "world",
		"Host":  "example.com",
	}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `contains(body, '{{name}}')`, want: true},
		{expression: `contains(body, '{{Host}}')`, want: false},
		{expression: `contains(body, '{{md5("hello world")}}')`, want: false},
		{expression: `contains(body, '{{randstr}}')`, want: false},
		{expression: `contains(body, 'world')`, want: true},
		// A literal with text of its own is a real needle even when the marker in
		// it renders to nothing.
		{expression: `contains(body, 'hello {{empty}}')`, want: true},
		{expression: `contains(body, '{{empty}}hello')`, want: true},
		{expression: `contains(body, '')`, want: true},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data))
		})
	}
}

// TestMatchDSLEmptyValueOutsideANeedle covers an empty value that the expression
// does not check with. A literal that is nothing but a marker, used in a
// comparison, is an intentional empty-value check; inside a compound expression
// the other terms still decide. Neither may be skipped as an empty needle.
func TestMatchDSLEmptyValueOutsideANeedle(t *testing.T) {
	data := map[string]interface{}{"body": "nothing to see here", "empty": "", "status_code": 200}

	t.Run("comparison", func(t *testing.T) {
		matcher := compileDSLMatcher(t, "or", false, `'{{empty}}' == ''`)
		require.True(t, matcher.MatchDSL(data), "an empty-value comparison is a real check")
	})

	t.Run("compound", func(t *testing.T) {
		matcher := compileDSLMatcher(t, "or", false, `!contains(body, '{{empty}}') || status_code == 200`)
		require.True(t, matcher.MatchDSL(data), "the terms around the empty needle still decide")
	})

	t.Run("negated needle alone", func(t *testing.T) {
		matcher := compileDSLMatcher(t, "or", false, `!contains(body, '{{empty}}')`)
		require.False(t, matcher.MatchDSL(data), "a negated empty needle is still not a check")
	})
}

// TestMatchDSLEmptyNeedleWrappedInParens covers the guard through redundant
// parentheses, which do not change what the expression checks with.
func TestMatchDSLEmptyNeedleWrappedInParens(t *testing.T) {
	data := map[string]interface{}{"body": "nothing to see here", "empty": ""}

	matcher := compileDSLMatcher(t, "or", false, `(contains(body, '{{empty}}'))`)
	require.False(t, matcher.MatchDSL(data), "an empty needle must not match every response")

	matcher = compileDSLMatcher(t, "or", false, `!(contains(body, '{{empty}}'))`)
	require.False(t, matcher.MatchDSL(data), "a negated empty needle is still not a check")
}

// TestMatchDSLEmptyValueOutsideTheNeedleKeepsItsAnswer covers the empty value in
// an argument that is not the needle. The text being searched and the other
// needles of a call are real checks, so an empty value there keeps the answer it
// had before the guard.
func TestMatchDSLEmptyValueOutsideTheNeedleKeepsItsAnswer(t *testing.T) {
	data := map[string]interface{}{"body": "hello admin tmp_name", "empty": ""}

	for _, expression := range []string{
		`!contains('{{empty}}', 'patched')`,
		`regex('^$', '{{empty}}')`,
		`!regex('admin', '{{empty}}')`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.True(t, matcher.MatchDSL(data), "the empty value is not the needle here")
		})
	}
}

// TestMatchDSLContainsAllDropsEmptyNeedle covers the other needles of a call.
// One empty needle used to skip the whole call, so a template could never match
// on the needles it does have. CVE-2020-36728 has this shape.
func TestMatchDSLContainsAllDropsEmptyNeedle(t *testing.T) {
	data := map[string]interface{}{"body": "hello admin tmp_name", "empty": ""}

	for _, expression := range []string{
		`contains_all(body, '{{empty}}', 'admin', 'tmp_name')`,
		`contains_all(body, '{{empty}}', 'admin')`,
		`contains_all(body, 'admin', '{{empty}}', 'tmp_name')`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.True(t, matcher.MatchDSL(data), "the needles that are there still decide the call")
		})
	}

	// Every needle went, so the call has nothing to check and is skipped.
	onlyEmpty := compileDSLMatcher(t, "or", false, `contains_all(body, '{{empty}}')`)
	require.False(t, onlyEmpty.MatchDSL(data))

	// A needle that is not empty and not in the body still decides it.
	missing := compileDSLMatcher(t, "or", false, `contains_all(body, '{{empty}}', 'absent')`)
	require.False(t, missing.MatchDSL(data))
}

// TestMatchDSLEmptyNeedleIsTheWholeArgument covers an argument that holds an
// empty marker next to text of its own, and a call that keeps the needles it has
// left. Only an argument that is exactly the empty literal is an empty needle:
// '{{empty}}' + 'admin' is the value 'admin', so the call is evaluated as it was
// written, and one empty needle among several no longer takes the whole call
// with it.
func TestMatchDSLEmptyNeedleIsTheWholeArgument(t *testing.T) {
	data := map[string]interface{}{"body": "hello alice", "empty": ""}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `contains_all(body, '{{empty}}' + 'admin', 'hello')`, want: false},
		{expression: `contains_all(body, concat('{{empty}}', 'admin'), 'hello')`, want: false},
		{expression: `contains(body, '{{empty}}' + 'alice')`, want: true},
		{expression: `contains(body, concat('{{empty}}', 'alice'))`, want: true},
		{expression: `contains_any(body, '{{empty}}', 'alice')`, want: true},
		{expression: `contains_any(body, 'alice', '{{empty}}')`, want: true},
		{expression: `contains_any(body, '{{empty}}', 'absent')`, want: false},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data), "the call decides with the needles it has left")
		})
	}

	// Every needle went, so the call has nothing to check and is skipped.
	onlyEmpty := compileDSLMatcher(t, "or", false, `contains_any(body, '{{empty}}')`)
	require.False(t, onlyEmpty.MatchDSL(data))
}

// TestMatchDSLNegativeEmptyNeedleKeepsItsAnswer covers the negative matcher,
// which is not skipped on an empty needle because inverting a match that was
// never a check would turn it into one that matches everything. A call whose
// needles all went keeps the answer it has with the empty value in place, so the
// inverted result is the one dev gives: false.
func TestMatchDSLNegativeEmptyNeedleKeepsItsAnswer(t *testing.T) {
	data := map[string]interface{}{"body": "hello alice", "empty": "", "empty2": ""}

	for _, expression := range []string{
		`contains_any(body, '{{empty}}')`,
		`contains_any(body, '{{empty}}', '{{empty2}}')`,
		`contains_all(body, '{{empty}}')`,
		`contains(body, '{{empty}}')`,
		`regex('{{empty}}', body)`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", true, expression)
			require.True(t, matcher.MatchDSL(data),
				"a call with no needle left keeps the answer the empty value gives, so the inverted result is dev's false")
		})
	}
}

// TestMatchDSLVariadicPrefixSuffixEmptyNeedles covers starts_with and ends_with,
// which take any number of needles. Every argument after the text is a needle, so
// an empty one is dropped and the others decide. Before this, the fixed needle
// table panicked on three or more arguments and an empty first alternative
// skipped a call that still had a real prefix to check.
func TestMatchDSLVariadicPrefixSuffixEmptyNeedles(t *testing.T) {
	data := map[string]interface{}{"body": "hello alice", "empty": "", "empty2": ""}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `starts_with(body, '{{empty}}', 'hello')`, want: true},
		{expression: `starts_with(body, 'hello', '{{empty}}')`, want: true},
		{expression: `starts_with(body, '{{empty}}', 'hello', '{{empty2}}')`, want: true},
		{expression: `starts_with(body, '{{empty}}', 'absent')`, want: false},
		{expression: `starts_with(body, 'a', 'b', '{{empty}}')`, want: false},
		{expression: `ends_with(body, '{{empty}}', 'alice')`, want: true},
		{expression: `ends_with(body, 'alice', '{{empty}}')`, want: true},
		{expression: `ends_with(body, '{{empty}}', 'alice', '{{empty2}}')`, want: true},
		{expression: `ends_with(body, '{{empty}}', 'absent')`, want: false},
		{expression: `ends_with(body, 'a', 'b', '{{empty}}')`, want: false},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data), "the prefix or suffix that is left decides the call")
		})
	}
}

// TestMatchDSLLinePrefixSuffixEmptyNeedles covers the line variants of the
// prefix and suffix calls, which search every line and share the same variadic
// needle shape.
func TestMatchDSLLinePrefixSuffixEmptyNeedles(t *testing.T) {
	data := map[string]interface{}{"body": "first line\nsecond line", "empty": "", "empty2": ""}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `line_starts_with(body, '{{empty}}')`, want: false},
		{expression: `line_starts_with(body, '{{empty}}', 'second')`, want: true},
		{expression: `line_starts_with(body, 'second', '{{empty}}')`, want: true},
		{expression: `line_starts_with(body, '{{empty}}', 'absent')`, want: false},
		{expression: `line_starts_with(body, 'a', 'b', '{{empty}}')`, want: false},
		{expression: `line_ends_with(body, '{{empty}}')`, want: false},
		{expression: `line_ends_with(body, '{{empty}}', 'line')`, want: true},
		{expression: `line_ends_with(body, 'line', '{{empty}}')`, want: true},
		{expression: `line_ends_with(body, '{{empty}}', 'absent')`, want: false},
		{expression: `line_ends_with(body, 'a', 'b', '{{empty}}')`, want: false},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data), "the line prefix or suffix that is left decides the call")
		})
	}
}

// TestMatchDSLRegexAllAnyEmptyPattern covers the multi-input regex calls. The
// pattern is the first argument and the only needle, so an empty pattern is not
// a check while an empty input is a value like any other.
func TestMatchDSLRegexAllAnyEmptyPattern(t *testing.T) {
	data := map[string]interface{}{"body": "hello alice", "empty": ""}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `regex_all('{{empty}}', body)`, want: false},
		{expression: `regex_all('{{empty}}', body, 'second')`, want: false},
		{expression: `regex_any('{{empty}}', body)`, want: false},
		{expression: `regex_any('{{empty}}', body, 'second')`, want: false},
		{expression: `regex_all('^hello', body)`, want: true},
		{expression: `regex_all('^hello', '{{empty}}')`, want: false},
		{expression: `regex_any('^hello', '{{empty}}')`, want: false},
		{expression: `regex_all('^hello', body, '{{empty}}')`, want: false},
		{expression: `regex_any('^hello', body, '{{empty}}')`, want: true},
		{expression: `!regex_all('^hello', '{{empty}}')`, want: true},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data), "only an empty pattern makes the call true for every response")
		})
	}
}

// TestMatchDSLAdjacentEmptyMarkers covers a literal filled by more than one
// marker. When all of them render empty the literal is an empty needle just as
// a single marker is.
func TestMatchDSLAdjacentEmptyMarkers(t *testing.T) {
	data := map[string]interface{}{"body": "hello alice", "empty": "", "empty2": ""}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `contains(body, '{{empty}}{{empty2}}')`, want: false},
		{expression: `contains_any(body, '{{empty}}{{empty2}}', 'absent')`, want: false},
		{expression: `contains_all(body, '{{empty}}{{empty2}}', 'hello')`, want: true},
		{expression: `contains_all(body, '{{empty}}{{empty2}}', 'absent')`, want: false},
		{expression: `starts_with(body, '{{empty}}{{empty2}}', 'hello')`, want: true},
		{expression: `starts_with(body, '{{empty}}{{empty2}}', 'absent')`, want: false},
		{expression: `ends_with(body, '{{empty}}{{empty2}}', 'alice')`, want: true},
		{expression: `contains(body, 'hello {{empty}}{{empty2}}')`, want: true},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data), "a literal that renders empty is an empty needle")
		})
	}
}

// TestMatchDSLHelperWrappedEmptyNeedles covers a marker passed through a helper
// that keeps the empty string. The rendered argument is still an empty needle,
// while a helper that adds text of its own is a real needle.
func TestMatchDSLHelperWrappedEmptyNeedles(t *testing.T) {
	data := map[string]interface{}{
		"body":   "hello alice",
		"empty":  "",
		"empty2": "",
		"token":  "",
		"olleh":  "olleh",
		"xhello": "xhello",
		"hellox": "hellox",
	}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `contains(body, tolower('{{token}}'))`, want: false},
		{expression: `contains(body, to_lower('{{token}}'))`, want: false},
		{expression: `contains(body, to_upper('{{token}}'))`, want: false},
		{expression: `contains(body, toupper('{{token}}'))`, want: false},
		{expression: `contains(body, trim_space('{{token}}'))`, want: false},
		{expression: `contains(body, trimspace('{{token}}'))`, want: false},
		{expression: `contains(body, concat('{{token}}'))`, want: false},
		{expression: `contains(body, trim('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trim_space(tolower('{{token}}')))`, want: false},
		{expression: `contains(body, concat('{{empty}}', '{{empty2}}'))`, want: false},
		{expression: `contains_any(body, tolower('{{token}}'), 'absent')`, want: false},
		{expression: `starts_with(body, tolower('{{token}}'), 'absent')`, want: false},
		{expression: `contains(body, concat('{{empty}}', 'alice'))`, want: true},
		{expression: `contains(body, tolower('{{empty}}alice'))`, want: true},
		{expression: `contains(body, reverse('{{token}}'))`, want: false},
		{expression: `contains(body, trim_left('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trimleft('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trim_right('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trimright('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trim_prefix('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trimprefix('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trim_suffix('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, trimsuffix('{{token}}', 'x'))`, want: false},
		// A helper whose other argument is a name the expression has to resolve
		// is an error when that name is missing, not an empty needle, so the
		// expression fails rather than matching on what is left of it.
		{expression: `contains_all(body, trim('{{empty}}', cutset), 'hello')`, want: false},
		{expression: `contains_all(body, trim('{{empty}}', 'x'), 'hello')`, want: true},
		{expression: `contains_all(body, trim_left('{{empty}}', cutset), 'hello')`, want: false},
		// The name can sit inside a nested call rather than directly in the
		// helper's argument list; the call still fails to resolve.
		{expression: `contains_all(body, trim('{{empty}}', trim(cutset)), 'hello')`, want: false},
		{expression: `contains_all(body, trim('{{empty}}', tolower(cutset)), 'hello')`, want: false},
		{expression: `contains_all(body, trim('{{empty}}', tolower('X')), 'hello')`, want: true},
		{expression: `contains(body, reverse('{{olleh}}'))`, want: true},
		{expression: `contains(body, trim_left('{{xhello}}', 'x'))`, want: true},
		{expression: `contains(body, trimleft('{{xhello}}', 'x'))`, want: true},
		{expression: `contains(body, trim_right('{{hellox}}', 'x'))`, want: true},
		{expression: `contains(body, trimright('{{hellox}}', 'x'))`, want: true},
		{expression: `contains(body, trim_prefix('{{xhello}}', 'x'))`, want: true},
		{expression: `contains(body, trimprefix('{{xhello}}', 'x'))`, want: true},
		{expression: `contains(body, trim_suffix('{{hellox}}', 'x'))`, want: true},
		{expression: `contains(body, trimsuffix('{{hellox}}', 'x'))`, want: true},
		{expression: `contains(body, replace('{{token}}', '-', '_'))`, want: false},
		{expression: `contains(body, replace('{{token}}', '', 'hello'))`, want: true},
		{expression: `contains(body, replace('hello', 'hello', '{{token}}'))`, want: false},
		{expression: `contains(body, replace('hello', 'x', '{{token}}'))`, want: true},
		{expression: `contains(body, url_encode('{{token}}'))`, want: false},
		{expression: `contains(body, url_encode('{{token}}', 1))`, want: false},
		{expression: `contains(body, url_decode('{{token}}'))`, want: false},
		{expression: `contains(body, base64('{{token}}'))`, want: false},
		{expression: `contains(body, base64_decode('{{token}}'))`, want: false},
		{expression: `contains(body, to_slug('{{token}}'))`, want: false},
		{expression: `contains(body, hex_encode('{{token}}'))`, want: false},
		{expression: `contains(body, hex_decode('{{token}}'))`, want: false},
		{expression: `contains(body, unicode_encode('{{token}}'))`, want: false},
		{expression: `contains(body, unicode_decode('{{token}}'))`, want: false},
		{expression: `contains(body, html_escape('{{token}}'))`, want: false},
		{expression: `contains(body, html_escape('{{token}}', 1))`, want: false},
		{expression: `contains(body, html_unescape('{{token}}'))`, want: false},
		{expression: `contains(body, remove_bad_chars('{{token}}', 'x'))`, want: false},
		{expression: `contains(body, concat('', '{{token}}'))`, want: false},
		{expression: `contains(body, concat('{{token}}', ''))`, want: false},
		{expression: `contains(body, concat('', '{{token}}', 'hello'))`, want: true},
		{expression: `contains(body, trim('hello alice', '{{token}}'))`, want: true},
		{expression: `contains(body, '{{empty}}' + '{{empty2}}')`, want: false},
		{expression: `contains(body, ('{{empty}}' + '{{empty2}}'))`, want: false},
		{expression: `contains_all(body, '{{empty}}' + '{{empty2}}', 'hello')`, want: true},
		{expression: `contains_any(body, '{{empty}}' + '{{empty2}}', 'absent')`, want: false},
		{expression: `starts_with(body, '{{empty}}' + '{{empty2}}', 'hello')`, want: true},
		{expression: `contains(body, 'hello' + '{{empty}}')`, want: true},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data), "the rendered helper argument decides whether it is empty")
		})
	}

	newline := map[string]interface{}{"body": "hello alice\n", "token": ""}
	matcher := compileDSLMatcher(t, "or", false, `contains(body, base64_py('{{token}}'))`)
	require.True(t, matcher.MatchDSL(newline), "base64_py of the empty string is a newline, not an empty needle")
}

// TestMatchDSLUnderscoreFreeAliasEmptyNeedles covers the aliases dsl registers
// without underscores for every search and helper call.
func TestMatchDSLUnderscoreFreeAliasEmptyNeedles(t *testing.T) {
	data := map[string]interface{}{
		"body":   "hello alice\nsecond line",
		"empty":  "",
		"empty2": "",
	}

	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `startswith(body, '{{empty}}')`, want: false},
		{expression: `startswith(body, '{{empty}}', 'hello')`, want: true},
		{expression: `startswith(body, 'hello', '{{empty}}')`, want: true},
		{expression: `startswith(body, '{{empty}}', 'absent')`, want: false},
		{expression: `endswith(body, '{{empty}}')`, want: false},
		{expression: `endswith(body, '{{empty}}', 'line')`, want: true},
		{expression: `endswith(body, 'line', '{{empty}}')`, want: true},
		{expression: `endswith(body, '{{empty}}', 'absent')`, want: false},
		{expression: `containsall(body, '{{empty}}', 'hello')`, want: true},
		{expression: `containsall(body, '{{empty}}', 'absent')`, want: false},
		{expression: `containsall(body, '{{empty}}')`, want: false},
		{expression: `containsany(body, '{{empty}}', 'alice')`, want: true},
		{expression: `containsany(body, '{{empty}}')`, want: false},
		{expression: `linestartswith(body, '{{empty}}', 'second')`, want: true},
		{expression: `linestartswith(body, '{{empty}}', 'absent')`, want: false},
		{expression: `linestartswith(body, '{{empty}}')`, want: false},
		{expression: `lineendswith(body, '{{empty}}', 'line')`, want: true},
		{expression: `lineendswith(body, '{{empty}}', 'absent')`, want: false},
		{expression: `lineendswith(body, '{{empty}}')`, want: false},
		{expression: `regexall('{{empty}}', body)`, want: false},
		{expression: `regexany('{{empty}}', body)`, want: false},
		{expression: `regexall('^hello', body)`, want: true},
		{expression: `regexany('^hello', body)`, want: true},
		{expression: `regexall('^hello', '{{empty}}')`, want: false},
		{expression: `regexany('^hello', '{{empty}}')`, want: false},
		{expression: `contains(body, replace('{{empty}}', '-', '_'))`, want: false},
		{expression: `contains(body, base64('{{empty}}'))`, want: false},
		{expression: `contains(body, base64decode('{{empty}}'))`, want: false},
		{expression: `contains(body, toslug('{{empty}}'))`, want: false},
		{expression: `contains(body, urlencode('{{empty}}'))`, want: false},
		{expression: `contains(body, htmlunescape('{{empty}}'))`, want: false},
		{expression: `contains(body, removebadchars('{{empty}}', 'x'))`, want: false},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, tc.expression)
			require.Equal(t, tc.want, matcher.MatchDSL(data), "the alias behaves like the call it names")
		})
	}
}

// TestMatchDSLEmptyNeedleCoverageForVariants covers the condition and polarity
// rules for the variadic, line, regex and helper paths.
func TestMatchDSLEmptyNeedleCoverageForVariants(t *testing.T) {
	data := map[string]interface{}{
		"body":        "hello alice\nsecond line",
		"empty":       "",
		"empty2":      "",
		"status_code": 200,
	}

	expressions := []string{
		`starts_with(body, '{{empty}}')`,
		`ends_with(body, '{{empty}}')`,
		`line_starts_with(body, '{{empty}}')`,
		`line_ends_with(body, '{{empty}}')`,
		`contains_any(body, '{{empty}}')`,
		`contains_all(body, '{{empty}}')`,
		`regex_all('{{empty}}', body)`,
		`regex_any('{{empty}}', body)`,
		`contains(body, tolower('{{empty}}'))`,
		`contains(body, '{{empty}}' + '{{empty2}}')`,
	}

	for _, expression := range expressions {
		t.Run(expression, func(t *testing.T) {
			alone := compileDSLMatcher(t, "or", false, expression)
			require.False(t, alone.MatchDSL(data))

			or := compileDSLMatcher(t, "or", false, expression, `status_code == 200`)
			require.True(t, or.MatchDSL(data))

			and := compileDSLMatcher(t, "and", false, expression, `status_code == 200`)
			require.False(t, and.MatchDSL(data), "and cannot be satisfied by an empty needle")

			negative := compileDSLMatcher(t, "or", true, expression)
			require.True(t, negative.MatchDSL(data), "a negative matcher keeps the answer dev gives before inverting it")
		})
	}

	kept := compileDSLMatcher(t, "and", false, `starts_with(body, '{{empty}}', 'hello')`, `status_code == 200`)
	require.True(t, kept.MatchDSL(data), "a variadic call with a needle left is still a check")
}

// TestMatchDSLEmptyNeedleKeepsStaticDateAsTime covers a static date literal
// that follows a dropped empty needle: the date literal is not a marker and has
// to keep the TIME type the expression language gave it.
func TestMatchDSLEmptyNeedleKeepsStaticDateAsTime(t *testing.T) {
	matcher := compileDSLMatcher(t, "and", false, `contains_all(body, '{{empty}}', '2026-12-17')`)

	require.False(t, matcher.MatchDSL(map[string]interface{}{"empty": "", "body": "2026-12-17"}),
		"a static date literal is not bound as the string it looks like")
}
