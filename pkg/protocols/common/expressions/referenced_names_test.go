package expressions

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestReferencedNames covers what a template value reads: plain placeholders,
// variables inside expressions, section markers, and markers that read nothing.
func TestReferencedNames(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  []string
	}{
		{value: "", want: nil},
		{value: "plain text", want: nil},
		{value: "{{hostname}}", want: []string{"hostname"}},
		{value: "{{hostname}}/{{path}}", want: []string{"hostname", "path"}},
		{value: "{{to_lower(username)}}", want: []string{"username"}},
		{value: "{{concat(first, second)}}", want: []string{"first", "second"}},
		{value: "{{md5('literal')}}", want: []string{"md5('literal')"}},
		{value: "{{2+2}}", want: []string{"2+2"}},
		// A name is read as the key it spells. The expression parser reads the
		// hyphen as a subtraction, and those extra names would make a declared
		// key of the same spelling a dependency of a value that never reads it.
		{value: "{{user-token}}", want: []string{"user-token"}},
		{value: "{{123}}", want: []string{"123"}},
		{value: "{{hostname}}{{hostname}}", want: []string{"hostname"}},
		{value: "§hostname§", want: []string{"hostname"}},
		{value: "§hostname§-{{path}}", want: []string{"hostname", "path"}},
		{value: "%7B%7Bhostname%7D%7D", want: []string{"hostname"}},
		{value: "{{hostname", want: nil},
		{value: "no markers § here", want: nil},
	} {
		t.Run(tc.value, func(t *testing.T) {
			require.Equal(t, tc.want, ReferencedNames(tc.value))
		})
	}
}

// TestReferencedNamesNestedMarker covers a marker inside a helper's string
// argument. The scan stops at the first closing brace, so the outer marker's text
// is not a name; the name that matters is the inner one, and a value that reads it
// has to be evaluated after it.
func TestReferencedNamesNestedMarker(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  []string
	}{
		{value: `{{to_upper('{{second}}')}}`, want: []string{"second"}},
		{value: `{{to_upper('x{{second}}y')}}`, want: []string{"second"}},
		{value: `{{concat('{{first}}', '{{second}}')}}`, want: []string{"first", "second"}},
		{value: `{{to_upper('{{second}}')}}-{{third}}`, want: []string{"second", "third"}},
	} {
		t.Run(tc.value, func(t *testing.T) {
			require.Equal(t, tc.want, ReferencedNames(tc.value))
		})
	}
}

// TestReferencedNamesExactKey covers a marker that parses as an expression and
// also names a declared key. The renderer gives an exact key precedence over the
// expression, so the marker text has to be reported as a dependency too, or a
// value that reads it is classified as static and keeps the decode-time result.
func TestReferencedNamesExactKey(t *testing.T) {
	require.Equal(t, []string{"a+b"}, ReferencedNames("{{a+b}}")[0:1])
	require.Contains(t, ReferencedNames("{{a+b}}"), "a")
	require.NotContains(t, ReferencedNames("{{concat(first, second)}}"), "concat(first, second)")
}

// TestReferencedNamesNestedMarkerBraces covers a nested marker whose helper
// arguments hold a single brace. A pattern that excludes braces cannot see the
// outer marker at all, so the name inside it was lost and the value that read it
// ran before it.
func TestReferencedNamesNestedMarkerBraces(t *testing.T) {
	require.Equal(t, []string{"second"}, ReferencedNames(`{{concat('{', '{{second}}')}}`))
	require.Equal(t, []string{"second"}, ReferencedNames(`{{concat('{{second}}', '}')}}`))
}

// TestReferencedNamesOuterBareNames covers names the outer expression reads
// beside the markers nested in it: they are not markers, so only the outer
// expression names them.
func TestReferencedNamesOuterBareNames(t *testing.T) {
	require.ElementsMatch(t, []string{"first", "second"}, ReferencedNames(`{{concat('{{first}}', second)}}`))
}

// TestReferencedNamesSharedSectionDelimiter covers two section markers that share
// a delimiter: the one that closes the first opens the second, so skipping it
// loses the second name and the value that reads it runs in the wrong order.
func TestReferencedNamesSharedSectionDelimiter(t *testing.T) {
	require.Contains(t, ReferencedNames("§unknown§second§-tail"), "second")
	require.Contains(t, ReferencedNames("§unknown§second§-tail"), "unknown")
}

// TestReferencedNamesSectionMarkerAfterText covers a section marker that follows
// text rather than another marker. The scan resumes on the closing delimiter, so
// the delimiter that opens the second marker is the one that closed the first,
// and the text between them is not a reason to skip it.
func TestReferencedNamesSectionMarkerAfterText(t *testing.T) {
	require.Contains(t, ReferencedNames("§known§ §second§-tail"), "known")
	require.Contains(t, ReferencedNames("§known§ §second§-tail"), "second")
}

// TestReferencedNamesSectionKeyWithSpace covers a declared key that holds a
// space. The renderer looks it up like any other key, so the scan has to report
// it rather than deciding for itself what a name looks like.
func TestReferencedNamesSectionKeyWithSpace(t *testing.T) {
	require.Contains(t, ReferencedNames("§a b§-tail"), "a b")
}

// TestReferencedNamesSectionMarkerPairNotASpaceName covers two markers separated
// by a space. The space is the text between them, not a name: recording it would
// make a declared " " key a dependency of a value that never reads it, and can
// close a cycle that does not exist.
func TestReferencedNamesSectionMarkerPairNotASpaceName(t *testing.T) {
	names := ReferencedNames("§known§ §known§")
	require.Contains(t, names, "known")
	require.NotContains(t, names, " ")
}

// TestCallsHelperBesideANestedMarker covers a helper call next to a nested
// marker. The reading stopped at the nested marker's closing braces, so the
// outer call was not a call and the value looked fixed: it was evaluated once at
// decode and every input reused that one result.
func TestCallsHelperBesideANestedMarker(t *testing.T) {
	require.True(t, CallsHelper(`{{concat('{{base}}', rand_int(1, 1000000))}}`))
	require.True(t, CallsHelper(`{{to_upper('{{second}}')}}`))
	require.True(t, CallsHelper(`{{sha256('{"method":"GET","url":"' + esc_url + '"}')}}`))
	require.False(t, CallsHelper(`{{base}}`))
	require.False(t, CallsHelper(`{{first + second}}`))
}
