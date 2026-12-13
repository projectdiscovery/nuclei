package expressions

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	"github.com/stretchr/testify/require"
)

// TestUnresolvedVariablesCheckCoversSectionMarkers covers the §name§ form, which
// the replacer substitutes exactly like {{name}}. A section marker that survived
// rendering is as unresolved as a brace one, and the guard that decides whether
// a request is sent has to see it.
func TestUnresolvedVariablesCheckCoversSectionMarkers(t *testing.T) {
	for _, tc := range []struct {
		data string
		want string
	}{
		{data: "§test§", want: "unresolved variables found: test"},
		{data: "/api/§test§/x", want: "unresolved variables found: test"},
		{data: "§test§/{{another}}", want: "unresolved variables found: test,another"},
		{data: "§first§§second§", want: "unresolved variables found: first,second"},
		// Not markers: an unclosed §, an empty pair, and text without markers.
		{data: "§test", want: ""},
		{data: "§§", want: ""},
		{data: "plain text", want: ""},
		// The brace form keeps its old answers, including the deliberate refusal
		// of an encoded marker.
		{data: "{{test}}", want: "unresolved variables found: test"},
		{data: "%7b%7btest%7d%7d", want: "unresolved variables found: test"},
		{data: "{{7*7}}", want: ""},
	} {
		t.Run(tc.data, func(t *testing.T) {
			err := ContainsUnresolvedVariables(tc.data)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.want)
		})
	}
}

// TestMarkerFormsAgreeWithReplacer pins the property that makes the guard worth
// having: if the replacer leaves a complete marker in the text, the guard reports
// it. The two forms are checked side by side so they cannot drift apart, and the
// encoded row records the one deliberate exception: the replacer cannot
// substitute an encoded marker, and the guard refuses it on purpose
// (TestUnresolvedVariablesCheck in variables_test.go).
func TestMarkerFormsAgreeWithReplacer(t *testing.T) {
	data := map[string]interface{}{"x": "X"}

	for _, tc := range []struct {
		text         string
		replaced     bool
		wantResolved bool
	}{
		{text: "{{x}}", replaced: true, wantResolved: true},
		{text: "§x§", replaced: true, wantResolved: true},
		{text: "/api/{{x}}/y", replaced: true, wantResolved: true},
		{text: "/api/§x§/y", replaced: true, wantResolved: true},
		{text: "{{missing}}", replaced: false, wantResolved: false},
		{text: "§missing§", replaced: false, wantResolved: false},
		{text: "/api/{{missing}}/y", replaced: false, wantResolved: false},
		{text: "/api/§missing§/y", replaced: false, wantResolved: false},
		// An unclosed marker is not a marker for either consumer.
		{text: "{{x", replaced: false, wantResolved: true},
		{text: "§x", replaced: false, wantResolved: true},
		// Deliberate: encoded braces are refused even though nothing replaces them.
		{text: "%7B%7Bx%7D%7D", replaced: false, wantResolved: false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			rendered := replacer.Replace(tc.text, data)
			require.Equal(t, tc.replaced, rendered != tc.text, "replacer behaviour for %q", tc.text)

			err := ContainsUnresolvedVariables(rendered)
			require.Equal(t, tc.wantResolved, err == nil, "guard answer for %q", tc.text)
		})
	}
}

// TestVariablesWithNamesCoversSectionMarkers covers the sibling guard that takes a
// map of known names: the section form has to be filtered by the same map, or a
// request that carries it is refused even when the name is known.
func TestVariablesWithNamesCoversSectionMarkers(t *testing.T) {
	names := map[string]interface{}{"known": "value"}

	require.NoError(t, ContainsVariablesWithNames(names, "/api/§known§/x"))
	require.EqualError(t, ContainsVariablesWithNames(names, "/api/§missing§/x"),
		"unresolved variables with values found: missing")
	require.NoError(t, ContainsVariablesWithNames(names, "/api/{{known}}/x"))
	require.EqualError(t, ContainsVariablesWithNames(names, "/api/{{missing}}/x"),
		"unresolved variables with values found: missing")
	require.EqualError(t, ContainsVariablesWithNames(names, "/api/§missing§/{{known}}/§other§"),
		"unresolved variables with values found: missing,other")
}

// TestVariablesWithIgnoreListCoversSectionMarkers covers the ignore-list guard,
// which is what a template's own signature uses to allow the markers it knows
// about.
func TestVariablesWithIgnoreListCoversSectionMarkers(t *testing.T) {
	skip := map[string]interface{}{"known": "value"}

	require.NoError(t, ContainsVariablesWithIgnoreList(skip, "/api/§known§/x"))
	require.EqualError(t, ContainsVariablesWithIgnoreList(skip, "/api/§missing§/x"),
		"unresolved variables with values found: missing")
	require.NoError(t, ContainsVariablesWithIgnoreList(skip, "/api/{{known}}/x"))
	require.EqualError(t, ContainsVariablesWithIgnoreList(skip, "/api/{{missing}}/x"),
		"unresolved variables with values found: missing")
}
