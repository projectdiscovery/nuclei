package dslmarkers

import (
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestResolve covers the markers a DSL expression can carry in its string
// literals: a plain name, an expression, both quote kinds, several markers and
// a value that has to be escaped for the literal it lands in.
func TestResolve(t *testing.T) {
	data := map[string]interface{}{
		"name":   "alice",
		"body":   "hello alice",
		"quote":  `a'b`,
		"double": `a"b`,
	}

	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `to_upper('{{name}}')`, want: `to_upper('alice')`},
		{expression: `contains(body, '{{name}}')`, want: `contains(body, 'alice')`},
		{expression: `concat('{{name}}', '-suffix')`, want: `concat('alice', '-suffix')`},
		{expression: `concat("{{name}}", "-suffix")`, want: `concat("alice", "-suffix")`},
		{expression: `concat('{{name}}', '{{name}}')`, want: `concat('alice', 'alice')`},
		{expression: `md5('{{to_lower(name)}}')`, want: `md5('alice')`},
		{expression: `contains(body, '{{quote}}')`, want: `contains(body, 'a\'b')`},
		{expression: `concat("{{double}}", "x")`, want: `concat("a\"b", "x")`},
		{expression: `contains(body, '{{concat("a\"b", name)}}')`, want: `contains(body, 'a"balice')`},
		{expression: `contains(body, "{{concat('a\'b', name)}}")`, want: `contains(body, "a'balice")`},
		{expression: `status_code == 200`, want: ``},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			got, err := Resolve(tc.expression, data, nil)
			if tc.want == "" {
				require.Error(t, err, "an expression without a marker has nothing to resolve")

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestResolveRefusesMarkerOutsideLiteral covers a marker that is not inside a
// string literal: it belongs to the expression language, not to the template.
func TestResolveRefusesMarkerOutsideLiteral(t *testing.T) {
	_, err := Resolve(`{{name}} == 'alice'`, map[string]interface{}{"name": "alice"}, nil)
	require.ErrorContains(t, err, "not inside a string literal")
}

// TestResolveReportsHelperFailure covers a marker whose expression cannot be
// evaluated: the error reaches the caller instead of an empty string.
func TestResolveReportsHelperFailure(t *testing.T) {
	_, err := Resolve(`contains(body, '{{base64_decode(bad)}}')`, map[string]interface{}{
		"body": "hello",
		"bad":  "!!!",
	}, nil)
	require.Error(t, err)
}

func TestHasMarkers(t *testing.T) {
	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `to_upper('{{name}}')`, want: true},
		{expression: `to_upper('{{to_lower("ALICE")}}')`, want: true},
		{expression: `contains(body,'-{{path}}')`, want: true},
		{expression: `to_upper('%7B%7Bname%7D%7D')`, want: false},
		{expression: `to_upper(name)`, want: false},
		{expression: `len(body) > 3`, want: false},
		{expression: `to_upper('plain')`, want: false},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			require.Equal(t, tc.want, HasMarkers(tc.expression))
		})
	}
}

// TestHasMarkersSeesBracesInArguments covers a marker whose helper arguments hold
// braces. The plain marker pattern cannot match it, and Resolve replaces it, so
// detection has to answer the resolver's question: otherwise the expression is
// evaluated unresolved and the marker never reaches the request.
func TestHasMarkersSeesBracesInArguments(t *testing.T) {
	for _, expression := range []string{
		`contains(body, '{{concat("{", name)}}')`,
		`contains(body, '{{concat(name, "}")}}')`,
		`to_upper('{{concat("{", name)}}')`,
	} {
		require.True(t, HasMarkers(expression), "%s holds a marker the resolver replaces", expression)
	}
}

// TestEscapedMarkerOpenerIsNotAMarker covers a marker written with an escaped
// opener. The expression language owns that text, so detection must not claim it
// and resolution must leave it in place, including beside a real marker.
func TestEscapedMarkerOpenerIsNotAMarker(t *testing.T) {
	require.False(t, HasMarkers(`concat('\{{name}}', '-suffix')`))

	data := map[string]interface{}{"name": "alice"}
	_, err := Resolve(`concat('\{{name}}', '-suffix')`, data, nil)
	require.Error(t, err, "an escaped opener leaves nothing to resolve")

	resolved, err := Resolve(`concat('\{{name}}', '{{name}}')`, data, nil)
	require.NoError(t, err)
	require.Equal(t, `concat('\{{name}}', 'alice')`, resolved)
}

// TestEscapedOpenerInsideAQuotedArgumentIsALiteral covers a helper argument that
// holds an escaped opener: the pair is a literal the helper reads, so the marker
// around it still resolves. An escaped pair outside the quoted arguments stays
// with the expression language, as the fixture below it keeps checking.
func TestEscapedOpenerInsideAQuotedArgumentIsALiteral(t *testing.T) {
	expression := `contains(body, "{{concat(name, \"\{{missing}}\")}}")`
	require.True(t, HasMarkers(expression), expression)

	resolved, err := Resolve(expression, map[string]interface{}{"name": "alice"}, nil)
	require.NoError(t, err)
	require.Equal(t, `contains(body, "alice{{missing}}")`, resolved)

	require.False(t, HasMarkers(`contains(body, "{{prefix \{{name}} suffix}}")`))
}

// TestResolveReplacesMarkerWithBracesInArguments covers the resolution side of a
// marker whose arguments hold braces: the value replaces the whole marker, not
// the inner braces.
func TestResolveReplacesMarkerWithBracesInArguments(t *testing.T) {
	resolved, err := Resolve(`contains(body, '{{concat("{", name)}}')`, map[string]interface{}{"name": "alice"}, nil)
	require.NoError(t, err)
	require.Equal(t, `contains(body, '{alice')`, resolved)
}

// TestResolveDecodesLiteralEscapes covers a marker inside a double-quoted
// literal, where the marker source carries the literal's escapes. The helper
// expression has to be rendered without them, and the value it produces has to
// be escaped for the literal it goes back into.
func TestResolveDecodesLiteralEscapes(t *testing.T) {
	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `to_upper("{{to_lower(\"alice\")}}")`, want: `to_upper("alice")`},
		{expression: `to_upper("{{to_lower(\'alice\')}}")`, want: `to_upper("alice")`},
		{expression: `to_upper('{{to_lower(\"alice\")}}')`, want: `to_upper('alice')`},
		{expression: `to_upper("{{concat(\"it's\", 'it\'s')}}")`, want: `to_upper("it'sit's")`},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			resolved, err := Resolve(tc.expression, map[string]interface{}{}, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, resolved)
		})
	}
}

// TestResolveDoubleQuotedMarkerWithBraces covers a marker inside a double-quoted
// literal whose text holds braces and the literal's escaped quotes. The
// expression scan cannot read that raw, so the span is read by brace depth.
func TestResolveDoubleQuotedMarkerWithBraces(t *testing.T) {
	data := map[string]interface{}{"name": "alice", "body": "{alice"}

	require.True(t, HasMarkers(`contains(body, "{{concat(\"{\", name)}}")`))

	resolved, err := Resolve(`contains(body, "{{concat(\"{\", name)}}")`, data, nil)
	require.NoError(t, err)
	require.Equal(t, `contains(body, "{alice")`, resolved)
}

// TestResolveDoubleQuotedMarkerWithBracePairs covers a marker inside a
// double-quoted literal whose helper argument holds a whole brace pair. The
// pair belongs to the argument string, not to the marker's closing braces.
func TestResolveDoubleQuotedMarkerWithBracePairs(t *testing.T) {
	data := map[string]interface{}{"name": "alice"}

	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `contains(body, "{{concat(\"}}\", name)}}")`, want: `contains(body, "}}alice")`},
		{expression: `to_upper("{{concat(\"{{\", name)}}")`, want: `to_upper("{{alice")`},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			require.True(t, HasMarkers(tc.expression))

			resolved, err := Resolve(tc.expression, data, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, resolved)
		})
	}
}

// TestResolveDoubleQuotedMarkerWithEscapedHelperQuotes covers a marker whose
// double-quoted helper arguments hold escaped quotes beside braces. The outer
// literal's escape pairs have to be read before the helper string boundaries
// are tracked, so an escaped quote does not end the helper string early.
func TestResolveDoubleQuotedMarkerWithEscapedHelperQuotes(t *testing.T) {
	data := map[string]interface{}{"name": "alice"}

	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `to_upper("{{concat(\"\\\"{\", name)}}")`, want: `to_upper("\"{alice")`},
		{expression: `contains(body, "{{concat(\"{\\\"\", name)}}")`, want: `contains(body, "{\"alice")`},
		{expression: `contains(body, "{{concat(\"{\\\"key\\\":\\\"\", name)}}")`, want: `contains(body, "{\"key\":\"alice")`},
		{expression: `contains(body, "{{concat(\"{\\\"a\\\"\", name)}}")`, want: `contains(body, "{\"a\"alice")`},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			require.True(t, HasMarkers(tc.expression))

			resolved, err := Resolve(tc.expression, data, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, resolved)

			present, marked, err := ResolveIfPresent(tc.expression, data, nil)
			require.NoError(t, err)
			require.True(t, marked)
			require.Equal(t, tc.want, present)
		})
	}
}

// TestResolveIfPresentSkipsScanWithoutMarkers covers the fast path for the
// common marker-free expression: the call must not scan or allocate.
func TestResolveIfPresentSkipsScanWithoutMarkers(t *testing.T) {
	data := map[string]interface{}{"body": "admin"}
	expression := `contains(body, 'admin')`

	allocs := testing.AllocsPerRun(100, func() {
		resolved, marked, err := ResolveIfPresent(expression, data, nil)
		if err != nil || marked || resolved != expression {
			t.Fatalf("unexpected result: resolved=%q marked=%v err=%v", resolved, marked, err)
		}
	})
	require.Zero(t, allocs)
}

// TestResolveIfPresent covers the combined check-and-resolve path callers use.
// It reports no markers for an expression without any inside a literal,
// resolves the ones it holds, and reports an error when a marker has to be
// refused for sitting outside a literal.
func TestResolveIfPresent(t *testing.T) {
	data := map[string]interface{}{"name": "alice"}

	for _, tc := range []struct {
		name         string
		expression   string
		wantResolved string
		wantMarked   bool
		wantErr      string
	}{
		{name: "no markers", expression: `to_upper(name)`, wantResolved: `to_upper(name)`},
		{name: "marker", expression: `to_upper('{{name}}')`, wantResolved: `to_upper('alice')`, wantMarked: true},
		{name: "marker outside literal only", expression: `{{name}}`, wantResolved: `{{name}}`},
		{name: "marker outside and inside literal", expression: `{{name}} == '{{name}}'`, wantMarked: true, wantErr: "not inside a string literal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved, marked, err := ResolveIfPresent(tc.expression, data, nil)
			require.Equal(t, tc.wantMarked, marked)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.wantResolved, resolved)
		})
	}
}

// TestResolveDecodesBackslashEscapes covers a marker whose text holds an escaped
// backslash. Decoding the literal's escapes first keeps one backslash in the
// value, rather than doubling it on the way through.
func TestResolveDecodesBackslashEscapes(t *testing.T) {
	data := map[string]interface{}{"x": "x"}

	resolved, err := Resolve(`to_upper("{{concat(\"a\\\\b\", x)}}")`, data, nil)
	require.NoError(t, err)
	require.Equal(t, `to_upper("a\\bx")`, resolved)
}

// TestPlainKeyWithApostropheIsAMarker covers a key that holds an apostrophe: it
// is not a helper argument, so the marker's closing pair still ends it.
func TestPlainKeyWithApostropheIsAMarker(t *testing.T) {
	expression := `contains(body, "{{user's {x} key}}")`
	require.True(t, HasMarkers(expression), expression)

	resolved, err := Resolve(expression, map[string]interface{}{"user's {x} key": "alice"}, nil)
	require.NoError(t, err)
	require.Equal(t, `contains(body, "alice")`, resolved)
}

// TestResolveReadsTheMarkerAfterBracesInSeparateArguments covers a candidate that
// pairs the closing braces of one argument with the opening braces of the next:
// it is not a marker, and the real marker in the following argument still
// resolves.
func TestResolveReadsTheMarkerAfterBracesInSeparateArguments(t *testing.T) {
	data := map[string]interface{}{"name": "alice"}

	got, err := Resolve(`concat('{{', '}}', '{{name}}')`, data, &dsl.EvalContext{Options: &types.Options{}})
	require.NoError(t, err, "braces split across arguments are not a marker")
	require.Equal(t, `concat('{{', '}}', 'alice')`, got)
}

// TestMarkersInLiteralsDoesNotRescanARunOfOpeners covers a literal that opens
// many markers and never closes one: the scan must not restart at the end of the
// literal for every opener, which is quadratic in the run length.
func TestMarkersInLiteralsDoesNotRescanARunOfOpeners(t *testing.T) {
	expression := `concat('` + strings.Repeat("{{", 60000) + `')`

	start := time.Now()
	markers := markersInLiterals(expression, findStringLiteralSpans(expression))
	elapsed := time.Since(start)

	require.Empty(t, markers, "an opener with no closing pair is not a marker")
	require.Less(t, elapsed, time.Second, "the literal is scanned once, not once per opener")
}

// TestMarkersInLiteralsDoesNotRescanWhenTheRunFinallyCloses covers the same run
// with one closing pair at the end: every opener in the run fails to close, and
// without a single pass each one rescans the rest of the literal, which is
// quadratic in the run length.
func TestMarkersInLiteralsDoesNotRescanWhenTheRunFinallyCloses(t *testing.T) {
	expression := `concat('` + strings.Repeat("{{", 60000) + `}}')`

	start := time.Now()
	markers := markersInLiterals(expression, findStringLiteralSpans(expression))
	elapsed := time.Since(start)

	// Only the innermost opener of the run closes; the rest stay open.
	require.Len(t, markers, 1)
	require.Equal(t, strings.LastIndex(expression, "{{"), markers[0].start)
	require.Less(t, elapsed, time.Second, "the literal is scanned once, not once per opener")
}

// TestResolveLeavesAnEscapedOpenerAlone covers a span whose inner opener is
// escaped. Substituting the name inside it would change the literal the author
// wrote, so the span is not a marker: HasMarkers says no and the caller runs the
// expression as it stands.
func TestResolveLeavesAnEscapedOpenerAlone(t *testing.T) {
	expression := `contains(body, '{{prefix \{{name}} suffix}}')`
	require.False(t, HasMarkers(expression))

	_, err := Resolve(expression, map[string]interface{}{"name": "alice"}, nil)
	require.Error(t, err)
}

// TestResolveKeepsQuotedCloserInsideHelperArgument covers a marker whose helper
// argument holds a closing pair in a string literal. The pair belongs to the
// argument, so the marker ends at its own pair and Resolve replaces it.
func TestResolveKeepsQuotedCloserInsideHelperArgument(t *testing.T) {
	data := map[string]interface{}{"body": "alice", "name": "alice"}
	for _, tc := range []struct {
		expression string
		want       string
	}{
		{`contains(body, '{{concat("a}}b", name)}}')`, `contains(body, 'a}}balice')`},
		{`contains(body, '{{concat("}}", name)}}')`, `contains(body, '}}alice')`},
		{`contains(body, "{{concat(\"a}}b\", name)}}")`, `contains(body, "a}}balice")`},
		{`contains(body, "{{concat(\"}}\", name)}}")`, `contains(body, "}}alice")`},
	} {
		require.True(t, HasMarkers(tc.expression), tc.expression)
		resolved, err := Resolve(tc.expression, data, nil)
		require.NoError(t, err, tc.expression)
		require.Equal(t, tc.want, resolved, tc.expression)
	}
}
