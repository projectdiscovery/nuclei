package dslmarkers

import (
	"testing"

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
	resolved, err := Resolve(`to_upper("{{to_lower(\"alice\")}}")`, map[string]interface{}{}, nil)
	require.NoError(t, err)
	require.Equal(t, `to_upper("alice")`, resolved)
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

// TestResolveDecodesBackslashEscapes covers a marker whose text holds an escaped
// backslash. Decoding the literal's escapes first keeps one backslash in the
// value, rather than doubling it on the way through.
func TestResolveDecodesBackslashEscapes(t *testing.T) {
	data := map[string]interface{}{"x": "x"}

	resolved, err := Resolve(`to_upper("{{concat(\"a\\\\b\", x)}}")`, data, nil)
	require.NoError(t, err)
	require.Equal(t, `to_upper("a\\bx")`, resolved)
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
