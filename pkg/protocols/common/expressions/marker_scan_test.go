package expressions

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// legacyFindVariableMatches is the marker scan this package used before plain
// names were matched without running the scan modes: it reads the text one byte
// at a time and always runs the four readings of a marker. It is kept here to
// check that the fast paths find the same markers.
func legacyFindVariableMatches(data string) [][]string {
	if !strings.Contains(data, "{{") && !strings.Contains(data, "%7") {
		return nil
	}
	var matches [][]string
	var memo scanMemo
	for i := 0; i < len(data); {
		a, ea := brace(data, i, true)
		b, eb := 0, false
		if a > 0 {
			b, eb = brace(data, i+a, true)
		}
		rawOpen := !ea && !eb
		if a == 0 || b == 0 {
			i++
			continue
		}
		nameStart := i + a + b
		var name string
		var end int
		var ok bool
		for _, attempt := range [][2]bool{{true, rawOpen}, {false, rawOpen}, {true, false}, {false, false}} {
			if name, end, ok = scanMarker(data, nameStart, attempt[0], attempt[1], &memo); ok {
				break
			}
		}
		if !ok {
			i++
			continue
		}
		for end < len(data) && strings.IndexByte(`"')}`, data[end]) >= 0 {
			end++
		}
		matches = append(matches, []string{data[i:end], name})
		i = end
	}
	return matches
}

func TestFindVariableMatchesMatchesLegacyScan(t *testing.T) {
	for _, data := range []string{
		"",
		"no markers here",
		"{{hostname}}",
		"{{hostname}}/{{randstr}}",
		`{"a":"{{username}}","b":"{{password}}"}`,
		`{{query}}"`,
		"{{a}}}",
		"{{a}}b{{c}}",
		"%7B%7Bhostname%7D%7D",
		"%7b%7bhostname%7d%7d",
		"{{%7Bhostname}}",
		"{{ hostname }}",
		"{{}}",
		"{{hostname",
		"single { brace and % percent",
		"%7B not a marker",
		"{{a{{b}}",
		"{{'}}'}}",
		"{{to_upper('a}}b')}}",
		strings.Repeat("x{", 200) + "{{hostname}}",
		strings.Repeat("%7", 100) + "{{hostname}}",
		strings.Repeat("{{hostname}}", 100),
	} {
		t.Run(data, func(t *testing.T) {
			require.Equal(t, legacyFindVariableMatches(data), findVariableMatches(data))
		})
	}
}

func TestFindVariableMatchesPlainName(t *testing.T) {
	matches := findVariableMatches("{{hostname}} and {{rand_int}}")
	require.Len(t, matches, 2)
	require.Equal(t, "hostname", matches[0][1])
	require.Equal(t, "rand_int", matches[1][1])
}

func TestFindVariableMatchesKeepsTrailingQuotes(t *testing.T) {
	matches := findVariableMatches(`{"query":"{{query}}"}`)
	require.Len(t, matches, 1)
	require.Equal(t, `{{query}}"}`, matches[0][0])
	require.Equal(t, "query", matches[0][1])
}

func TestIsNumericalExpressionMatchesRegexp(t *testing.T) {
	oracle := regexp.MustCompile(`^[0-9+\-/\W]+$`)

	for _, data := range []string{
		"",
		"2+2",
		"1-1",
		"a",
		"status_code",
		"a+b",
		"_",
		"__x",
		"1/2",
		"100%",
		"{{x}}",
		"a b",
		"é",
		"1é",
		"to_lower(x)",
		"'literal'",
		"==",
		"2+2==4",
		"x_1",
	} {
		require.Equal(t, oracle.MatchString(data), isNumericalExpression(data), "isNumericalExpression(%q)", data)
	}
}

func TestContainsUnresolvedVariablesMarkerShapes(t *testing.T) {
	require.NoError(t, ContainsUnresolvedVariables("{{2+2}}"), "a literal is solved by the engine")
	require.NoError(t, ContainsUnresolvedVariables("{{'text'}}"), "a literal string is solved by the engine")

	err := ContainsUnresolvedVariables("{{query}}")
	require.ErrorContains(t, err, "query")

	err = ContainsUnresolvedVariables("%7B%7Bquery%7D%7D")
	require.ErrorContains(t, err, "query")

	require.NoError(t, ContainsUnresolvedVariables("single { brace and % percent"))
}
