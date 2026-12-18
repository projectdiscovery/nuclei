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
		{value: "{{to_lower(username)}}", want: []string{"to_lower(username)", "username"}},
		{value: "{{concat(first, second)}}", want: []string{"concat(first, second)", "first", "second"}},
		{value: "{{md5('literal')}}", want: []string{"md5('literal')"}},
		{value: "{{2+2}}", want: []string{"2+2"}},
		// A name is read as the key it spells. The expression parser reads the
		// hyphen as a subtraction, and those extra names would make a declared
		// key of the same spelling a dependency of a value that never reads it.
		{value: "{{user-token}}", want: []string{"user-token"}},
		{value: "{{123}}", want: []string{"123"}},
		{value: "{{hostname}}{{hostname}}", want: []string{"hostname"}},
		{value: "§hostname§", want: []string{"hostname"}},
		// The names come back as the scanners find them, not in marker order: the
		// callers use them as a set.
		{value: "§hostname§-{{path}}", want: []string{"path", "hostname"}},
		{value: "%7B%7Bhostname%7D%7D", want: []string{"hostname"}},
		{value: "{{hostname", want: nil},
		{value: "no markers § here", want: nil},
	} {
		t.Run(tc.value, func(t *testing.T) {
			require.Equal(t, tc.want, ReferencedNames(tc.value))
		})
	}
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
