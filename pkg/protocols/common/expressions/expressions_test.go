package expressions

import (
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
	"github.com/stretchr/testify/require"
)

func TestEvaluate(t *testing.T) {
	items := []struct {
		input    string
		expected string
		extra    map[string]interface{}
	}{
		{input: "{{url_encode('test}aaa')}}", expected: "test%7Daaa", extra: map[string]interface{}{}},
		{input: "{{hex_encode('PING')}}", expected: "50494e47", extra: map[string]interface{}{}},
		{input: "{{hex_encode('{{')}}", expected: "7b7b", extra: map[string]interface{}{}},
		{input: `{{concat("{{", 123, "*", 123, "}}")}}`, expected: "{{123*123}}", extra: map[string]interface{}{}},
		{input: `{{concat("{{", "123*123", "}}")}}`, expected: "{{123*123}}", extra: map[string]interface{}{}},
		{input: `{{"{{" + '123*123' + "}}"}}`, expected: `{{"{{" + '123*123' + "}}"}}`, extra: map[string]interface{}{}},
		{input: `{{a + '123*123' + b}}`, expected: `aa123*123bb`, extra: map[string]interface{}{"a": "aa", "b": "bb"}},
		{input: `{{concat(123,'*',123)}}`, expected: "123*123", extra: map[string]interface{}{}},
		{input: `{{1+1}}`, expected: "{{1+1}}", extra: map[string]interface{}{}},
		{input: `{{"1"+"1"}}`, expected: `{{"1"+"1"}}`, extra: map[string]interface{}{}},
		{input: `{{"1" + '*' + "1"}}`, expected: `{{"1" + '*' + "1"}}`, extra: map[string]interface{}{}},
		{input: `{{"a" + 'b' + "c"}}`, expected: `{{"a" + 'b' + "c"}}`, extra: map[string]interface{}{}},
		{input: `{{10*2}}`, expected: `{{10*2}}`, extra: map[string]interface{}{}},
		{input: `{{10/2}}`, expected: `{{10/2}}`, extra: map[string]interface{}{}},
		{input: `{{10-2}}`, expected: `{{10-2}}`, extra: map[string]interface{}{}},
		{input: "test", expected: "test", extra: map[string]interface{}{}},
		{input: "{{hex_encode(Item)}}", expected: "50494e47", extra: map[string]interface{}{"Item": "PING"}},
		{input: "{{hex_encode(Item)}}\r\n", expected: "50494e47\r\n", extra: map[string]interface{}{"Item": "PING"}},
		{input: "{{someTestData}}{{hex_encode('PING')}}", expected: "{{someTestData}}50494e47", extra: map[string]interface{}{}},
		{input: `_IWP_JSON_PREFIX_{{base64("{\"iwp_action\":\"add_site\",\"params\":{\"username\":\"\"}}")}}`, expected: "_IWP_JSON_PREFIX_eyJpd3BfYWN0aW9uIjoiYWRkX3NpdGUiLCJwYXJhbXMiOnsidXNlcm5hbWUiOiIifX0=", extra: map[string]interface{}{}},
		{input: "{{}}", expected: "{{}}", extra: map[string]interface{}{}},
		{input: `"{{hex_encode('PING')}}"`, expected: `"50494e47"`, extra: map[string]interface{}{}},
		// encoding functions must propagate unresolved markers instead of hiding them
		{input: "{{base64(rawhash)}}", expected: "{{contact_id}}{{email}}", extra: map[string]any{
			"rawhash": `{"contact_id":"{{contact_id}}","email":"{{email}}"}`,
		}},
		// regression: string concatenation of variables inside base64() must not
		// stringify the parameter list (govaluate produced "[admin:]admin" here)
		{input: "{{base64(username + ':' + password)}}", expected: "YWRtaW46YWRtaW4=", extra: map[string]interface{}{"username": "admin", "password": "admin"}},
	}
	for _, item := range items {
		value, err := Evaluate(item.input, item.extra)
		require.Nil(t, err, "could not evaluate helper")

		require.Equal(t, item.expected, value, "could not get correct expression")
	}
}

func TestEval(t *testing.T) {
	items := []struct {
		input    string
		values   map[string]interface{}
		expected interface{}
	}{
		{input: "'a' + 'a'", values: nil, expected: "aa"},
		{input: "10 + to_number(b)", values: map[string]interface{}{"b": "4"}, expected: float64(14)},
	}
	for _, item := range items {
		value, err := Eval(item.input, item.values)
		require.Nil(t, err, "could not evaluate helper")
		require.Equal(t, item.expected, value, "could not get correct expression")
	}
}

func TestEvaluateDoesNotReinterpretResolvedValues(t *testing.T) {
	items := []struct {
		name     string
		input    string
		expected string
		extra    map[string]interface{}
	}{
		{
			name:     "helper syntax in resolved values stays literal",
			input:    "/?x={{body}}",
			expected: `/?x={{md5("Hello")}}-by-Adelle`,
			extra: map[string]interface{}{
				"body": `{{md5("Hello")}}-by-Adelle`,
			},
		},
		{
			name:     "resolved values cannot access other variables",
			input:    "Authorization: {{body}}",
			expected: "Authorization: {{secret_token}}",
			extra: map[string]interface{}{
				"body":         "{{secret_token}}",
				"secret_token": "top-secret-cia-mi6-kgb-mossad-classified",
			},
		},
		{
			name:     "template-authored placeholders inside helper expressions still resolve",
			input:    "{{base64('{{Host}}')}}",
			expected: "MTI3LjAuMC4x",
			extra: map[string]interface{}{
				"Host": "127.0.0.1",
			},
		},
	}

	for _, item := range items {
		t.Run(item.name, func(t *testing.T) {
			value, err := Evaluate(item.input, item.extra)
			require.NoError(t, err)
			require.Equal(t, item.expected, value)
		})
	}
}

func TestEvaluateReplacesExpressionsInTheirOwnPosition(t *testing.T) {
	t.Parallel()

	// tpl and echo stand for response values that repeat an expression's text.
	values := map[string]any{
		"seed": "hello",
		"tpl":  "{{to_upper(seed)}}",
		"echo": "{{base64('127.0.0.1')}}",
		"Host": "127.0.0.1",
	}

	items := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "resolved value echoes a later expression",
			input:    "[{{tpl}}] {{to_upper(seed)}}",
			expected: "[{{to_upper(seed)}}] HELLO",
		},
		{
			name:     "general marker value echoes a later expression",
			input:    "[§tpl§] {{to_upper(seed)}}",
			expected: "[{{to_upper(seed)}}] HELLO",
		},
		{
			name:     "resolved value echoes an expression with substituted arguments",
			input:    "{{echo}} {{base64('{{Host}}')}}",
			expected: "{{base64('127.0.0.1')}} MTI3LjAuMC4x",
		},
		{
			name:     "helper result echoes a later expression",
			input:    "{{concat('{{', 'to_upper(seed)', '}}')}} {{to_upper(seed)}}",
			expected: "{{to_upper(seed)}} HELLO",
		},
		{
			name:     "repeated expression is evaluated in each position",
			input:    "{{to_upper(seed)}}-{{to_upper(seed)}}",
			expected: "HELLO-HELLO",
		},
	}

	for _, item := range items {
		t.Run(item.name, func(t *testing.T) {
			t.Parallel()

			value, err := Evaluate(item.input, values)
			require.NoError(t, err)
			require.Equal(t, item.expected, value)
		})
	}
}

func TestEvaluateDoesNotResolveGeneralMarkersFromResolvedValues(t *testing.T) {
	t.Parallel()

	value, err := Evaluate("Authorization: {{body}}", map[string]any{
		"body":         "§secret_token§",
		"secret_token": "top-secret-cia-mi6-kgb-mossad-classified",
	})
	require.NoError(t, err)
	require.Equal(t, "Authorization: §secret_token§", value)
}

func TestEvaluateDoesNotExecuteHelpersFromResolvedValues(t *testing.T) {
	var calls int

	withTestHelperFunction(t, "test_side_effect", func(args ...interface{}) (interface{}, error) {
		calls++
		return "ok", nil
	})

	value, err := Evaluate("{{body}}", map[string]interface{}{
		"body": "{{test_side_effect(1)}}",
	})
	require.NoError(t, err)
	require.Equal(t, "{{test_side_effect(1)}}", value)
	require.Zero(t, calls)
}

func TestEvaluateDoesNotCompileResolvedValuesInsideHelperExpressions(t *testing.T) {
	var calls int

	withTestHelperFunction(t, "test_side_effect", func(args ...interface{}) (interface{}, error) {
		calls++
		return true, nil
	})

	items := []struct {
		name       string
		expression string
	}{
		{
			name:       "parenthesis marker",
			expression: "{{contains('{{body}}', 'needle')}}",
		},
		{
			name:       "general marker",
			expression: "{{contains('§body§', 'needle')}}",
		},
	}

	for _, item := range items {
		t.Run(item.name, func(t *testing.T) {
			calls = 0

			value, err := Evaluate(item.expression, map[string]interface{}{
				"body": "value', 'missing') || test_side_effect() || contains('",
			})
			require.NoError(t, err)
			require.Equal(t, "false", value)
			require.Zero(t, calls)
		})
	}
}

func TestEvaluatePreservesStringLiteralPlaceholderBytes(t *testing.T) {
	withTestHelperFunction(t, "test_echo", func(args ...interface{}) (interface{}, error) {
		require.Len(t, args, 1)
		return args[0], nil
	})

	items := []struct {
		name       string
		expression string
	}{
		{
			name:       "parenthesis marker",
			expression: "{{test_echo('{{body}}')}}",
		},
		{
			name:       "general marker",
			expression: "{{test_echo('§body§')}}",
		},
	}

	for _, item := range items {
		t.Run(item.name, func(t *testing.T) {
			value, err := Evaluate(item.expression, map[string]interface{}{
				"body": "a\nb\tc\rd\\e'f\"g",
			})
			require.NoError(t, err)
			require.Equal(t, "a\nb\tc\rd\\e'f\"g", value)
		})
	}
}

func TestEvaluateHyphenatedPlaceholderNames(t *testing.T) {
	value, err := Evaluate("foo-bar: {{foo-bar}}", map[string]interface{}{
		"foo-bar": "baz",
	})
	require.NoError(t, err)
	require.Equal(t, "foo-bar: baz", value)
}

func TestEvaluateReturnsErrorForInvalidTemplateExpression(t *testing.T) {
	_, err := Evaluate("{{base64()}}", map[string]interface{}{})
	require.Error(t, err)
	require.ErrorContains(t, err, `failed to evaluate expression "base64()"`)
}

func TestEvaluateReturnsInputOnError(t *testing.T) {
	t.Parallel()

	input := "{{secret_token}} {{base64()}}"

	value, err := Evaluate(input, map[string]any{
		"secret_token": "top-secret-cia-mi6-kgb-mossad-classified",
	})
	require.Error(t, err)
	require.Equal(t, input, value)
}

func TestEvaluateErrorDoesNotLeakResolvedValues(t *testing.T) {
	_, err := Evaluate("{{base64('{{secret_token}}', 'extra')}}", map[string]interface{}{
		"secret_token": "top-secret-cia-mi6-kgb-mossad-classified",
	})
	require.Error(t, err)
	require.ErrorContains(t, err, `failed to evaluate expression "base64('{{secret_token}}', 'extra')"`)
	require.NotContains(t, err.Error(), "top-secret-cia-mi6-kgb-mossad-classified")
}

func TestEvaluatePlainExpressionsWithMarkerLikeValues(t *testing.T) {
	value, err := Evaluate("{{body != ''}}", map[string]interface{}{
		"body": "{{contact_id}}",
	})
	require.NoError(t, err)
	require.Equal(t, "true", value)
}

func TestEvaluatePreservesVisibleMarkersFromHelperResults(t *testing.T) {
	value, err := Evaluate("{{concat(body, '-x')}}", map[string]interface{}{
		"body": "{{contact_id}}",
	})
	require.NoError(t, err)
	require.Equal(t, "{{contact_id}}-x", value)
}

func TestEvaluatePreservesNestedUnresolvedMarker(t *testing.T) {
	value, err := Evaluate("{{base64(rawhash)}}", map[string]interface{}{
		"rawhash": "{{md5('{{contact_id}}')}}",
	})
	require.NoError(t, err)
	require.Equal(t, "{{md5('{{contact_id}}')}}", value, "a nested unresolved marker is preserved, not encoded")
	require.ErrorContains(t, ContainsUnresolvedVariables(value), "contact_id")
}

// TestFindExpressionSpansRendersEveryExpression guards the scan over a string
// with more expressions than any fixed cap would allow: a generated body or a
// long payload list repeats one expression hundreds of times, and the ones past
// the cap used to be sent as literal "{{...}}" text.
func TestFindExpressionSpansRendersEveryExpression(t *testing.T) {
	const repeats = 600
	text := strings.Repeat("{{to_upper('a')}}", repeats)

	rendered, err := Evaluate(text, nil)
	require.NoError(t, err)
	require.NotContains(t, rendered, "{{", "an expression was left unrendered")
	require.Equal(t, strings.Repeat("A", repeats), rendered)
}

// TestFindExpressionSpansStopsAtAnEmptyOpenMarker guards the loop's termination
// without the cap it used to rely on: an empty open marker matches everywhere and
// never moves the scan forward.
func TestFindExpressionSpansStopsAtAnEmptyOpenMarker(t *testing.T) {
	require.Nil(t, findExpressionSpans("{{a}}", "", "}}", nil))
}

// TestFindExpressionSpansEndsWhenNoCloseMarkerFollows guards the cost of an
// unclosed marker: every open marker used to rescan the whole suffix looking for
// a close marker that is not there, so a string of open markers took quadratic
// time now that the pass cap is gone. The first failed close search ends it.
func TestFindExpressionSpansEndsWhenNoCloseMarkerFollows(t *testing.T) {
	text := strings.Repeat("{{", 2000000)

	done := make(chan []expressionSpan, 1)
	go func() { done <- findExpressionSpans(text, marker.ParenthesisOpen, marker.ParenthesisClose, nil) }()

	select {
	case spans := <-done:
		require.Empty(t, spans)
	case <-time.After(10 * time.Second):
		t.Fatal("the scan did not finish: an unclosed marker still rescans the suffix")
	}

	// a later open marker can still close on a marker an earlier candidate passed
	// over, so the scan only ends when no close marker follows at all
	require.Len(t, findExpressionSpans("{{x {{to_upper('a')}}", marker.ParenthesisOpen, marker.ParenthesisClose, nil), 1)
}

// TestFindExpressionSpansBoundsTheSearchForAPlainMarker covers text that repeats
// a plain placeholder, a base key rather than an expression: the candidate at
// each open marker used to be extended to every later close marker in the
// suffix, and each of those candidates was parsed, so a body of them cost
// quadratic work. Only a close marker that can end an expression is looked for
// now, and the bytes read are budgeted, so the scan stays linear.
func TestFindExpressionSpansBoundsTheSearchForAPlainMarker(t *testing.T) {
	base := map[string]any{"token": "value"}

	for _, text := range []string{
		strings.Repeat("{{token}}", 200000),
		strings.Repeat("{{ ", 200000) + "}}",
	} {
		done := make(chan []expressionSpan, 1)
		go func() { done <- findExpressionSpans(text, marker.ParenthesisOpen, marker.ParenthesisClose, base) }()

		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("the scan did not finish on %d bytes: a plain marker still tries every later close marker", len(text))
		}
	}

	// a quoted close marker is still passed over for the one that ends the call
	spans := findExpressionSpans(`{{concat('}a}}b}}c}}', 'd')}}`, marker.ParenthesisOpen, marker.ParenthesisClose, nil)
	require.Len(t, spans, 1)
	require.Equal(t, `concat('}a}}b}}c}}', 'd')`, spans[0].expression)
}

// TestFindExpressionSpansReachesAnExpressionAfterRejectedCandidates guards the
// cost of a run of rejected candidates: each one costs a bounded look, and those
// looks are charged to the scan's budget, so a run of two thousand of them is
// cheap and the expression after them is still found and rendered.
func TestFindExpressionSpansReachesAnExpressionAfterRejectedCandidates(t *testing.T) {
	text := strings.Repeat("{{ ", 2000) + "}}" + "{{to_upper('a')}}"

	spans := findExpressionSpans(text, marker.ParenthesisOpen, marker.ParenthesisClose, nil)
	require.Len(t, spans, 1, "the expression after the rejected candidates is not found")
	require.Equal(t, "to_upper('a')", spans[0].expression)

	rendered, err := Evaluate(text, nil)
	require.NoError(t, err)
	require.Contains(t, rendered, "A", "the expression after the rejected candidates is left unrendered")
}

// TestFindExpressionsWithBracketMarkers guards a closer that is itself a bracket:
// "]]" was counted as a closing bracket before it could end the expression, so a
// template written with [[ ]] markers found nothing.
func TestFindExpressionsWithBracketMarkers(t *testing.T) {
	require.Equal(t, []string{"to_upper('a')"}, FindExpressions("[[to_upper('a')]]", "[[", "]]", nil))
}

// TestFindExpressionSpansReadsALongExpression guards the length the scan reads
// between markers: an expression longer than the cache threshold is still an
// expression, because nothing here caps a candidate's length. What ends the scan
// is the budget for looks that found nothing, not the size of one look.
func TestFindExpressionSpansReadsALongExpression(t *testing.T) {
	// a single argument longer than the cache threshold, still well inside the
	// scan's limit
	arg := strings.Repeat("a", maxCachedSourceLen+100)
	text := "{{to_upper('" + arg + "')}}"

	spans := findExpressionSpans(text, marker.ParenthesisOpen, marker.ParenthesisClose, nil)
	require.Len(t, spans, 1, "an expression longer than the cache threshold is still an expression")
	require.Equal(t, "to_upper('"+arg+"')", spans[0].expression)
}

// TestEvaluateKeepsAQuoteInABracketedName guards the scan of a candidate: a quote
// inside a bracketed variable name is part of the name, so it must not be read as
// the start of a string that swallows the closer.
func TestEvaluateKeepsAQuoteInABracketedName(t *testing.T) {
	rendered, err := Evaluate("{{to_upper([a'b])}}", map[string]interface{}{"a'b": "x"})
	require.NoError(t, err)
	require.Equal(t, "X", rendered)
}

// TestEvaluateRendersALongExpression guards the length of a candidate: a helper
// call that embeds a large literal, such as a serialized payload, is a real
// template expression and has to render whatever its length.
func TestEvaluateRendersALongExpression(t *testing.T) {
	payload := strings.Repeat("a", 5000)

	rendered, err := Evaluate("{{to_upper('"+payload+"')}}", nil)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("A", 5000), rendered)
}

// TestEvaluateKeepsACloserInsideABracketedName guards the closer check: a "}}"
// inside a bracketed variable name is part of the name, not the end of the
// expression.
func TestEvaluateKeepsACloserInsideABracketedName(t *testing.T) {
	rendered, err := Evaluate("{{to_upper([a'}}'b])}}", map[string]interface{}{"a'}}'b": "x"})
	require.NoError(t, err)
	require.Equal(t, "X", rendered)
}

// TestEvaluateEndsABracketedNameAtItsFirstBracket guards the name's extent: the
// parser ends a bracketed name at its first ']', so the quote after it starts a
// string and a "}}" inside that string is not the closer.
func TestEvaluateEndsABracketedNameAtItsFirstBracket(t *testing.T) {
	rendered, err := Evaluate("{{concat([a[b], '}}')}}", map[string]interface{}{"a[b": "x"})
	require.NoError(t, err)
	require.Equal(t, "x}}", rendered)
}

// TestFindExpressionSpansStopsWhenTheBudgetIsSpent pins what happens when the
// budget runs out: the scan ends and an expression after that point is not
// found. The budget is charged for looks that found nothing, so a text full of
// unclosed quotes spends it, and this is the limit a later expression runs into.
func TestFindExpressionSpansStopsWhenTheBudgetIsSpent(t *testing.T) {
	text := strings.Repeat("{{'", 200000) + "}}" + "{{to_upper('a')}}"

	spans := findExpressionSpans(text, marker.ParenthesisOpen, marker.ParenthesisClose, nil)
	require.Empty(t, spans, "the scan kept going after its budget was spent")
}
