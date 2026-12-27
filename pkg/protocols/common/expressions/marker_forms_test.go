package expressions

import (
	"strings"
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
		// A name runs to the next section character: the replacer reads one that
		// spans a line break the same way, so the guard has to as well.
		{data: "body=§missing\r\nname§", want: "unresolved variables found: missing\r\nname"},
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

// TestUnresolvedVariablesCheckLeavesOtherEscapedBytes covers text whose escape
// sequences end in A7 without being an escaped §. The request builder writes §
// as %C2%A7, so only that spelling can carry a section marker, and decoding a
// bare %A7 turns ordinary escaped text into one.
func TestUnresolvedVariablesCheckLeavesOtherEscapedBytes(t *testing.T) {
	for _, data := range []string{
		"/%E5%A4%A7%E5%A4%A7", // 大大
		"/%D0%A7",             // Ч
		"/%E3%81%A7",          // で
		"/api/%A7missing%A7/x",
	} {
		require.NoError(t, ContainsUnresolvedVariables(data), "guard refused %q", data)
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

// TestDecodedSectionMarkersSkipsBodiesWithoutAnEscape pins the gate in front of
// the offset table: the table is a machine word per byte, and every request body
// runs through the guard, so a body that carries only a plain % must not build
// one.
func TestDecodedSectionMarkersSkipsBodiesWithoutAnEscape(t *testing.T) {
	body := strings.Repeat("100% of the payload, no marker here. ", 1000)

	decoded, origin := decodedSectionMarkers(body)
	require.Equal(t, body, decoded)
	require.Nil(t, origin, "no offset table is built when nothing is escaped")

	// An escaped § is still decoded, in every casing.
	for _, escaped := range []string{"%C2%A7", "%C2%a7", "%c2%A7", "%c2%a7"} {
		decoded, origin = decodedSectionMarkers("a" + escaped + "name" + escaped + "b")
		require.Equal(t, "a§name§b", decoded)
		require.Len(t, origin, len(decoded))
	}
}

// TestUnresolvedVariablesSeesBothMarkerForms pins the guard the request path
// uses: both marker forms count, so a section marker that survived rendering is
// reported like a brace one.
func TestUnresolvedVariablesSeesBothMarkerForms(t *testing.T) {
	require.EqualError(t, ContainsUnresolvedVariables("§missing§"), "unresolved variables found: missing")
	require.EqualError(t, ContainsUnresolvedVariables(`contains(body, '{{missing}}')`),
		"unresolved variables found: missing")
}

// TestSectionMarkerNamesFromEncodedSpelling covers a marker that reaches the guard
// in its percent-encoded spelling, which is what the http builder produces: the
// name has to be read from the same buffer the offsets came from.
func TestSectionMarkerNamesFromEncodedSpelling(t *testing.T) {
	for _, tc := range []struct {
		data string
		want string
	}{
		{data: "/api/%C2%A7missing%C2%A7/x", want: "unresolved variables found: missing"},
		{data: "/api/%c2%a7missing%c2%a7/x", want: "unresolved variables found: missing"},
		// The percent escape is case-insensitive, so a spelling that mixes the
		// case of the two bytes is the same marker.
		{data: "/api/%C2%a7missing%C2%a7/x", want: "unresolved variables found: missing"},
		{data: "/api/%c2%A7missing%c2%A7/x", want: "unresolved variables found: missing"},
		// Encoded and brace markers in one string keep their document order.
		{data: "/%C2%A7a%C2%A7/{{b}}/%C2%A7c%C2%A7", want: "unresolved variables found: a,b,c"},
	} {
		t.Run(tc.data, func(t *testing.T) {
			require.EqualError(t, ContainsUnresolvedVariables(tc.data), tc.want)
		})
	}
}

// TestEncodedSectionNameMatchesKnownNames covers the map and ignore-list paths
// with an encoded name: a name the caller knows must not be reported just because
// it arrived percent-encoded.
func TestEncodedSectionNameMatchesKnownNames(t *testing.T) {
	known := map[string]interface{}{"known": "value"}
	require.NoError(t, ContainsVariablesWithNames(known, "/api/%C2%A7known%C2%A7/x"))
	require.NoError(t, ContainsVariablesWithIgnoreList(known, "/api/%C2%A7known%C2%A7/x"))
	require.EqualError(t, ContainsVariablesWithNames(known, "/api/%C2%A7missing%C2%A7/x"),
		"unresolved variables with values found: missing")
}

// A brace name is read from the text as it is: the replacer looks up the key
// between the braces, so a name that carries an escaped section character is
// still that key, and the guard must not reject a name the template declares.
func TestVariablesWithNamesKeepsAnEscapedSectionCharacterInABraceName(t *testing.T) {
	names := map[string]interface{}{"a%C2%A7b": "value"}

	require.NoError(t, ContainsVariablesWithNames(names, "{{a%C2%A7b}}"))
	require.EqualError(t, ContainsVariablesWithNames(names, "{{a%C2%A7c}}"),
		"unresolved variables with values found: a%C2%A7c")
}

// A section character inside an expression the engine can solve is part of that
// expression, not a marker: a matcher that compares a body with the literal text
// md5('§') must keep matching it.
func TestUnresolvedVariablesCheckKeepsAQuotedSectionCharacter(t *testing.T) {
	require.NoError(t, ContainsUnresolvedVariables("{{md5('§')}}"))
	require.EqualError(t, ContainsUnresolvedVariables("§x§ {{md5('§')}}"), "unresolved variables found: x")
}

// TestSectionMarkersInsideBraceExpressionsAreNotReported covers a section marker
// that sits inside a brace match: it belongs to that name or expression, not to
// the text around it, so the section scan must not report it as unresolved.
func TestSectionMarkersInsideBraceExpressionsAreNotReported(t *testing.T) {
	// An expression the engine can solve keeps its quoted section characters.
	require.NoError(t, ContainsUnresolvedVariables("{{md5('§a§')}}"))

	// A declared key that carries encoded delimiters is read as written, so the
	// decoded copy must not add the section name inside it.
	known := map[string]interface{}{"a%C2%A7b%C2%A7c": "value"}
	require.NoError(t, ContainsVariablesWithNames(known, "{{a%C2%A7b%C2%A7c}}"))

	// A standalone marker is still reported.
	require.EqualError(t, ContainsUnresolvedVariables("%C2%A7missing%C2%A7"), "unresolved variables found: missing")
}

// A section character inside a brace match cannot open a marker that closes on
// one outside it: the braces own that character, so the marker outside is read
// on its own.
func TestSectionCharacterInsideBracesCannotPairOutside(t *testing.T) {
	known := map[string]interface{}{"known": "value"}
	require.NoError(t, ContainsVariablesWithNames(known, "{{md5('§')}}§known§"),
		"the section character inside the braces is not a delimiter")

	require.EqualError(t, ContainsUnresolvedVariables("{{md5('§')}}§missing§"),
		"unresolved variables found: missing",
		"the marker outside the braces is still read")
}

// A brace name that holds section characters is not an arithmetic expression:
// the section sign is not something the expression engine reads, so the text is
// reported instead of being skipped as digits and operators.
func TestSectionSignInsideABraceNameIsNotNumeric(t *testing.T) {
	require.EqualError(t, ContainsUnresolvedVariables("{{1§2§3}}"), "unresolved variables found: 1§2§3",
		"a name the expression engine cannot read is a marker, not an expression")
}

// TestSectionDelimiterTextBetweenMarkersIsNotAName covers the text that sits
// between two complete markers. The replacer consumes the delimiter that closed
// a marker it resolved and looks for the next placeholder past it, so that text
// is never looked up: §payload§/§payload§ renders both markers and keeps the
// slash. Reading it as a name refuses a template that renders fine, and it adds
// nothing when the first marker does not resolve, because that marker is
// reported on its own.
func TestSectionDelimiterTextBetweenMarkersIsNotAName(t *testing.T) {
	skip := map[string]interface{}{"payload": "value", "known": "value"}

	require.NoError(t, ContainsVariablesWithIgnoreList(skip, "/api/§payload§/§payload§"))
	require.NoError(t, ContainsVariablesWithIgnoreList(skip, "/api/§known§missing§"))

	// Adjacent markers share no delimiter, so both names are read.
	require.EqualError(t, ContainsVariablesWithIgnoreList(skip, "/api/§first§§second§/x"),
		"unresolved variables with values found: first,second")

	// A name the ignore list does not cover is still refused.
	require.EqualError(t, ContainsVariablesWithIgnoreList(skip, "/api/§missing§/x"),
		"unresolved variables with values found: missing")
}

// TestSectionGuardBlocksNamesThatReachTheRequest covers the guard's purpose: a
// section marker the replacer cannot resolve is left in the request, so every
// name it would leave there is refused.
func TestSectionGuardBlocksNamesThatReachTheRequest(t *testing.T) {
	names := map[string]interface{}{"known": "value", "other": "value"}

	require.EqualError(t, ContainsVariablesWithNames(names, "/api/§missing§/x"),
		"unresolved variables with values found: missing")
	require.EqualError(t, ContainsVariablesWithNames(names, "/api/§first§§second§/x"),
		"unresolved variables with values found: first,second")
	// A name that resolves does not hide the marker that follows it.
	require.EqualError(t, ContainsVariablesWithNames(names, "/api/§known§missing§unknown§/x"),
		"unresolved variables with values found: unknown")
	require.EqualError(t, ContainsVariablesWithIgnoreList(names, "/api/§missing§/x"),
		"unresolved variables with values found: missing")
}

// TestSectionGuardAllowsTextTheReplacerNeverLooksUp covers the other side of the
// same rule. A pair that fails leaves its opener and the scan asks again from
// the delimiter that would have closed it; when a later marker resolves, that
// delimiter is taken and the earlier name no longer sits between two of them, so
// the request carries no complete marker of its own.
func TestSectionGuardAllowsTextTheReplacerNeverLooksUp(t *testing.T) {
	names := map[string]interface{}{"payload": "value", "known": "value"}

	require.NoError(t, ContainsVariablesWithNames(names, "literal § and §payload§"))
	require.NoError(t, ContainsVariablesWithNames(names, "/api/§known§missing§"))
	require.NoError(t, ContainsVariablesWithNames(names, "/api/§payload§/§payload§"))
	require.NoError(t, ContainsVariablesWithIgnoreList(names, "literal § and §payload§"))
}

// TestSectionGuardReadsTheMarkerAResolvedOneJoins covers the delimiters on both
// sides of a substitution. A resolved marker takes the two delimiters around it,
// so the ones outside it end up next to each other in the text the request
// carries: §first§known§last§ renders as §firstvaluelast§, a marker nothing
// resolved, and the guard has to refuse it.
func TestSectionGuardReadsTheMarkerAResolvedOneJoins(t *testing.T) {
	names := map[string]interface{}{"known": "value"}

	require.EqualError(t, ContainsVariablesWithNames(names, "/api/§first§known§last§/x"),
		"unresolved variables with values found: first§known§last")
	require.EqualError(t, ContainsVariablesWithIgnoreList(names, "/api/§first§known§last§/x"),
		"unresolved variables with values found: first§known§last")

	// A marker that resolves on its own, with nothing outside it, still leaves
	// no marker behind.
	require.NoError(t, ContainsVariablesWithNames(names, "/api/§known§/x"))
}

// TestLeftBehindMarkerIsReportedBesideASignatureName covers the marker a
// signature leaves in the body it sends. The renderer substitutes the
// signature's own defaults, and the delimiter that closed a marker beside one
// of them opens that default instead: §missing§region§ renders as
// §missing<value>, so the target receives a section sign that never closes and
// the guard has to refuse the request. A complete marker is the other guard's
// business, and text between two markers is written with the spaces around it,
// so neither is reported here.
func TestLeftBehindMarkerIsReportedBesideASignatureName(t *testing.T) {
	skip := map[string]interface{}{"region": struct{}{}}

	require.EqualError(t, ContainsLeftBehindSectionMarkers(skip, "§missing§region§"),
		"unresolved variables found: missing")
	require.EqualError(t, ContainsLeftBehindSectionMarkers(skip, "/api/§missing§region§"),
		"unresolved variables found: missing")

	require.NoError(t, ContainsLeftBehindSectionMarkers(skip, "§region§/§region§"))
	require.NoError(t, ContainsLeftBehindSectionMarkers(skip, "literal § and §region§"))
	require.NoError(t, ContainsLeftBehindSectionMarkers(skip, "§missing§"))
	// The delimiters outside a resolved marker join, and that marker is read
	// whole by the other guard.
	require.NoError(t, ContainsLeftBehindSectionMarkers(skip, "§first§region§last§"))
}

// TestSectionGuardReportsALeftBehindMarkerWithAnIgnoreList covers the ignore
// list: an ignored name is not a substitution, so the marker beside it is
// reported there too, and a section character inside an expression is not a
// marker of its own.
func TestSectionGuardReportsALeftBehindMarkerWithAnIgnoreList(t *testing.T) {
	known := map[string]interface{}{"region": "us-east-1"}

	require.EqualError(t, ContainsVariablesWithIgnoreList(known, "/api/§missing§region§"),
		"unresolved variables with values found: missing")
	require.NoError(t, ContainsLeftBehindSectionMarkers(known, "{{md5('§missing§region§')}}"),
		"a section character inside an expression belongs to that expression")
	require.NoError(t, ContainsVariablesWithIgnoreList(known, "literal § and §region§"))

	// A payload the request declares is substituted by the render, so the name
	// it forms is not a marker the signature left behind.
	require.EqualError(t, ContainsLeftBehindSectionMarkers(known, "§p§region§"),
		"unresolved variables found: p")
	withPayload := map[string]interface{}{"region": "us-east-1", "p": struct{}{}}
	require.NoError(t, ContainsLeftBehindSectionMarkers(withPayload, "§p§region§"))
}

// TestSectionSignsInProseAreNotMarkers covers text that carries two section
// signs as prose, such as German legal citations in a body, a query string or
// a value read from a response. The text between them has spaces at its ends,
// written as is or URL-encoded, so it is no name and the request is sent.
func TestSectionSignsInProseAreNotMarkers(t *testing.T) {
	skip := map[string]interface{}{"region": "us-east-1"}
	for _, data := range []string{
		`{"text":"gem. § 5 und § 6 UStG"}`,
		"§5 und §6",
		"price: 5§ or 6§",
		"GET /search?q=%C2%A7+823+und+%C2%A7+826+BGB HTTP/1.1",
		"q=%C2%A7%20433%20und%20%C2%A7%20434",
	} {
		require.NoError(t, ContainsUnresolvedVariables(data), data)
		require.NoError(t, ContainsVariablesWithIgnoreList(skip, data), data)
		require.NoError(t, ContainsVariablesWithNames(skip, data), data)
	}
	// Prose before a real marker does not hide it.
	require.EqualError(t, ContainsUnresolvedVariables("gem. § 5 und /api/§missing§"),
		"unresolved variables found: missing")
	require.EqualError(t, ContainsUnresolvedVariables("§ 5 und § 6 /api/§missing§"),
		"unresolved variables found: missing")
	// The sign that ends prose written without a space after the first sign
	// still opens the marker that follows it.
	require.EqualError(t, ContainsUnresolvedVariables("gem. §5 und §missing§"),
		"unresolved variables found: missing")
	require.EqualError(t, ContainsVariablesWithIgnoreList(skip, "gem. §5 und §missing§"),
		"unresolved variables with values found: missing")
	require.EqualError(t, ContainsVariablesWithNames(skip, "gem. §5 und §missing§"),
		"unresolved variables with values found: missing")
	require.EqualError(t, ContainsUnresolvedVariables("q=%C2%A75+und+%C2%A7missing%C2%A7"),
		"unresolved variables found: missing")
}
