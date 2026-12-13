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
