package expressions

import (
	"strings"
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

// TestReferencedNamesSelfHyphenatedKey covers a value that names the key it is
// written on, spelled with a hyphen. The name is not a plain placeholder here:
// while the value is evaluated its exact key is missing, so the renderer falls
// back to the expression the text parses to, and the operands of that
// expression are dependencies. Reporting only the name leaves the value
// unordered against them, and it renders before they exist.
func TestReferencedNamesSelfHyphenatedKey(t *testing.T) {
	declared := map[string]struct{}{"a-b": {}, "a": {}, "b": {}, "plain": {}}

	require.Equal(t, []string{"a-b", "a", "b"}, ReferencedNamesForValue("{{a-b}}", declared, "a-b"))
	// A plain name reads itself either way, so it keeps the single read.
	require.Equal(t, []string{"plain"}, ReferencedNamesForValue("{{plain}}", declared, "plain"))
	// A hyphenated name that is not the value being read stays one read.
	require.Equal(t, []string{"a-b"}, ReferencedNamesForValue("{{a-b}}", declared, "other"))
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

// TestReferencedNamesNestedMarkers covers names read by a marker nested in an
// expression's string argument. The inner marker is replaced before the outer
// expression runs, so the names it reads are dependencies of the outer value.
func TestReferencedNamesNestedMarkers(t *testing.T) {
	require.Equal(t, []string{"alias"}, ReferencedNames("{{md5('{{alias}}')}}"))
	require.Equal(t, []string{"body", "needle"}, ReferencedNames("{{contains(body, '{{needle}}')}}"))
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

// TestReferencedNamesOperatorKey covers a placeholder key that also parses as
// an expression. The exact marker text is still the key the renderer reads.
func TestReferencedNamesOperatorKey(t *testing.T) {
	require.Contains(t, ReferencedNames("{{http-method}}-tail"), "http-method")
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

// TestReferencedNamesLoneClosingBrace covers a declared key that holds a lone
// closing brace. The scan stops on that brace, but the renderer reads the key up
// to the next closing pair, so a value that reads such a key has to be reported
// as reading it rather than as a fixed value.
func TestReferencedNamesLoneClosingBrace(t *testing.T) {
	require.Contains(t, ReferencedNames("{{foo}bar}}"), "foo}bar")
}

// TestReferencedNamesStandaloneSpaceKey covers a section marker whose key is a
// single space. It is a marker of its own, so the renderer looks the space up and
// the value that reads it has to stay runtime-dependent. The space between two
// markers is still not a name.
func TestReferencedNamesStandaloneSpaceKey(t *testing.T) {
	require.Contains(t, ReferencedNames("§ §"), " ")
	require.NotContains(t, ReferencedNames("§known§ §known§"), " ")
}

// TestAnalyzeValueIncompleteScan covers a value whose marker the bounded scan
// stops short of. The renderer evaluates the whole marker, so the scan reports
// an incomplete reading instead of a value that reads nothing.
func TestAnalyzeValueIncompleteScan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
	}{
		{
			name:  "closing pairs beyond the attempts",
			value: `{{concat('}a}}b}}c}}d}}e}}f}}g}}h}}i}}', unix_time())}}`,
		},
		{
			name:  "closer beyond the window",
			value: `{{concat('` + strings.Repeat("a", markerFallbackWindow) + `}', unix_time())}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			analysis := AnalyzeValue(tc.value)

			require.False(t, analysis.Complete, "the scan stopped before the marker's own closer")
			require.False(t, analysis.CallsHelper, "no marker was read at all")
			require.Empty(t, analysis.Names, "no marker was read at all")
		})
	}

	// A value the scan reads to the end is complete, whether it calls a helper
	// or reads nothing.
	require.True(t, AnalyzeValue("{{md5(secret)}}").Complete)
	require.True(t, AnalyzeValue("{{md5(secret)}}").CallsHelper)
	require.True(t, AnalyzeValue("{{hostname}}/{{path}}").Complete)
	require.True(t, AnalyzeValue("plain text").Complete)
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
