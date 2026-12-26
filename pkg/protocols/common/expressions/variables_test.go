package expressions

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/stretchr/testify/require"
)

func withTestHelperFunction(t *testing.T, name string, fn govaluate.ExpressionFunction) {
	t.Helper()

	originalFn, hadFn := dsl.HelperFunctions[name]
	dsl.HelperFunctions[name] = fn

	t.Cleanup(func() {
		if hadFn {
			dsl.HelperFunctions[name] = originalFn
			return
		}
		delete(dsl.HelperFunctions, name)
	})
}

func TestUnresolvedVariablesCheck(t *testing.T) {
	tests := []struct {
		data string
		err  error
	}{
		{"{{test}}", errors.New("unresolved variables found: test")},
		{"{{test}}/{{another}}", errors.New("unresolved variables found: test,another")},
		{"test", nil},
		{`{"value":"test%20value"}`, nil},
		{"%7b%7btest%7d%7d", errors.New("unresolved variables found: test")},
		{"%7B%7Bfirst%2Asecond%7D%7D", errors.New("unresolved variables found: first%2Asecond")},
		{"{%7btest}%7d", errors.New("unresolved variables found: test")},
		{"%7B{test%7D}", errors.New("unresolved variables found: test")},
		{"{{7*7}}", nil},
		{"{{'a'+'b'}}", nil},
		{"{{'a'}}", nil},
	}
	for _, test := range tests {
		err := ContainsUnresolvedVariables(test.data)
		if test.err == nil {
			require.NoError(t, err, "could not get unresolved variables")
			continue
		}
		require.EqualError(t, err, test.err.Error(), "could not get unresolved variables")
		require.ErrorIs(t, err, ErrUnresolvedVariables)
	}
}

func TestReferencesVariables(t *testing.T) {
	names := map[string]interface{}{"Hostname": "", "Port": ""}

	tests := []struct {
		data string
		want bool
	}{
		{data: "user@{{Hostname}}", want: true},
		{data: "{{to_lower(Hostname)}}:{{Port}}", want: true},
		{data: "{{Hostname_suffix}}", want: false},
		{data: "{{secret}}-{{to_upper(seed)}}", want: false},
		{data: "{{7*7}}", want: false},
		{data: "Hostname", want: false},
	}

	for _, test := range tests {
		require.Equal(t, test.want, ReferencesVariables(test.data, names), test.data)
	}
}

func TestUnresolvedVariablesCheckDoesNotExecuteHelpers(t *testing.T) {
	var calls int
	withTestHelperFunction(t, "test_side_effect", func(args ...interface{}) (interface{}, error) {
		calls++
		return "ok", nil
	})

	err := ContainsUnresolvedVariables("{{test_side_effect(1)}}")
	require.NoError(t, err)
	require.Zero(t, calls)
}

func TestVariableChecksInspectAllInputs(t *testing.T) {
	checks := map[string]func(...string) error{
		"unresolved": ContainsUnresolvedVariables,
		"names": func(items ...string) error {
			return ContainsVariablesWithNames(map[string]interface{}{"known": "value"}, items...)
		},
		"ignore list": func(items ...string) error {
			return ContainsVariablesWithIgnoreList(map[string]interface{}{"known": "value"}, items...)
		},
	}
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			for _, items := range [][]string{
				{"literal", "{{missing}}"},
				{"", "literal", "{{missing}}"},
				{"{{missing}}", "literal"},
				{"literal", "{{missing}}", "literal"},
			} {
				err := check(items...)
				require.ErrorContains(t, err, "missing", "%v", items)
			}
			require.NoError(t, check("literal", "{{7*7}}", "other"))
			require.NoError(t, check())
		})
	}
}

func TestEncodedMarkersAreMatchedSeparately(t *testing.T) {
	data := "/a?x=%7B%7Bu%7D%7D&y=%7B%7Bv%7D%7D"

	matches := findVariableMatches(data)
	require.Len(t, matches, 2)
	require.Equal(t, "u", matches[0][1])
	require.Equal(t, "v", matches[1][1])

	known := map[string]interface{}{"u": "1", "v": "2"}
	require.NoError(t, ContainsVariablesWithIgnoreList(known, data))

	err := ContainsUnresolvedVariables(data)
	require.EqualError(t, err, "unresolved variables found: u,v")
}

func TestMixedMarkersAreMatchedSeparately(t *testing.T) {
	matches := findVariableMatches("{{a}}/%7B%7Bb%7D%7D/{{c}}")
	require.Len(t, matches, 3)
	require.Equal(t, "a", matches[0][1])
	require.Equal(t, "b", matches[1][1])
	require.Equal(t, "c", matches[2][1])
}

func TestRawMarkerKeepsEncodedCloserInsideItsDSL(t *testing.T) {
	for _, data := range []string{`{{md5("%7d%7d")}}`, `{{concat(BaseURL, "%7D%7D")}}`} {
		matches := findVariableMatches(data)
		require.Len(t, matches, 1, data)
		require.Equal(t, data[2:len(data)-2], matches[0][1], data)
	}
	require.NoError(t, ContainsUnresolvedVariables(`{{md5("%7d%7d")}}`))
	require.True(t, ReferencesVariables(`{{concat(BaseURL, "%7D%7D")}}`, map[string]interface{}{"BaseURL": ""}))
}

func TestMixedMarkerDoesNotCrossIntoNextRawMarker(t *testing.T) {
	matches := findVariableMatches("{{u%7D%7D/{{v}}")
	require.Len(t, matches, 2)
	require.Equal(t, "u", matches[0][1])
	require.Equal(t, "v", matches[1][1])
	known := map[string]interface{}{"u": "1", "v": "2"}
	require.NoError(t, ContainsVariablesWithIgnoreList(known, "{{u%7D%7D/{{v}}"))
}

func TestUnbalancedQuoteDoesNotCrossIntoNextMarker(t *testing.T) {
	for _, tc := range []struct {
		data  string
		names []string
	}{
		{`/?a=%7B%7B'%7D%7D&b=%7B%7B'%7D%7D`, []string{"'", "'"}},
		{`%7B%7Ba'%7D%7D/%7B%7Bb'%7D%7D`, []string{"a'", "b'"}},
		{`{{u'%7D%7D/{{v'}}`, []string{"u'", "v'"}},
		{`{{a"}}/{{b"}}`, []string{`a"`, `b"`}},
	} {
		matches := findVariableMatches(tc.data)
		var names []string
		for _, m := range matches {
			names = append(names, m[1])
		}
		require.Equal(t, tc.names, names, tc.data)
	}
}

func TestQuotedMarkerPairsDoNotTruncateExpression(t *testing.T) {
	for _, tc := range []struct {
		data  string
		names []string
	}{
		{`%7B%7Bmd5("%7b%7b%7d%7d")%7D%7D`, []string{`md5("%7b%7b%7d%7d")`}},
		{`%7B%7Bmd5('%7b%7b%7d%7d')%7D%7D`, []string{`md5('%7b%7b%7d%7d')`}},
		{`{{md5("%7b%7b%7d%7d")}}`, []string{`md5("%7b%7b%7d%7d")`}},
		{`{{md5("{{%7d%7d")}}/{{v}}`, []string{`md5("{{%7d%7d")`, "v"}},
		{`/?a=%7B%7B'%7D%7D&b=%7B%7B'%7D%7D`, []string{"'", "'"}},
	} {
		var names []string
		for _, m := range findVariableMatches(tc.data) {
			names = append(names, m[1])
		}
		require.Equal(t, tc.names, names, tc.data)
	}
}

func TestEncodedMarkerKeepsQuotedEncodedCloser(t *testing.T) {
	data := `%7B%7Bmd5("%7d%7d")%7D%7D`
	matches := findVariableMatches(data)
	require.Len(t, matches, 1)
	require.Equal(t, `md5("%7d%7d")`, matches[0][1])
	require.NoError(t, ContainsUnresolvedVariables(data))
}

// TestUnresolvedVariablesKeepsEncodedSectionInsideBraceMarker covers a brace
// marker whose name holds an encoded section marker. Decoding it for the scan
// must not turn it into an expression the engine can solve: the request still
// carries the unresolved marker.
func TestUnresolvedVariablesKeepsEncodedSectionInsideBraceMarker(t *testing.T) {
	require.Error(t, ContainsUnresolvedVariables("{{1%A72}}"))
}

func TestMarkerWithBracesInItsStringLiteralIsOneMarker(t *testing.T) {
	// A JSON object inside a string argument holds a lone }, which used to end
	// the reading before the marker's own closer, so the marker was reported
	// truncated or not at all and the names it reads went unseen.
	value := `{{sha256('{"method":"GET","url":"' + esc_url + '","body":"","timestamp":"' + ts + '"}')}}`

	matches := findVariableMatches(value)
	require.Len(t, matches, 1, value)
	require.Equal(t, value[2:len(value)-2], matches[0][1], value)
	require.Equal(t, []string{"esc_url", "ts"}, ReferencedNames(value))
	require.True(t, CallsHelper(value))
}

func TestMarkerReadsTheCloserItsTextParsesAt(t *testing.T) {
	for _, tc := range []struct {
		data string
		name string
	}{
		{`{{md5('{"a":"b"}')}}`, `md5('{"a":"b"}')`},
		{`{{concat('{"a":"b"}', BaseURL)}}`, `concat('{"a":"b"}', BaseURL)`},
		{`{{sha256('{}')}}-{{base}}`, `sha256('{}')`},
	} {
		matches := findVariableMatches(tc.data)
		require.NotEmpty(t, matches, tc.data)
		require.Equal(t, tc.name, matches[0][1], tc.data)
	}
}

func TestMarkerReadsFunctionlessExpressionWithBraceInString(t *testing.T) {
	for _, tc := range []struct {
		data string
		name string
		read string
	}{
		{`{{host + '/?q={}'}}`, `host + '/?q={}'`, "host"},
		{`{{a == '}'}}`, `a == '}'`, "a"},
	} {
		matches := findVariableMatches(tc.data)
		require.Len(t, matches, 1, tc.data)
		require.Equal(t, tc.name, matches[0][1], tc.data)
		require.Contains(t, ReferencedNames(tc.data), tc.read, tc.data)
	}
}

// The two sizes are timed on the same machine and compared with each other, so a
// loaded runner moves both: four times the text costs about four times the work
// when the scan reads each marker once and far more when it rescans. An absolute
// budget measured 603ms on a shared runner for work that takes 96ms here, which
// says nothing about the scan.
// TestFindVariableMatchesSkipsFallbackForCompleteMarkers covers a body of
// complete markers: each one closes where its text says, so the scan reads it on
// the strictest attempt and never takes a looser one. That count is the property
// the name claims, and it does not depend on how fast the machine is. The size
// comparison after it keeps a quadratic scan from passing.
func TestFindVariableMatchesSkipsFallbackForCompleteMarkers(t *testing.T) {
	in := strings.Repeat("{{md5('abc')}}", 128*1024)
	matches, complete, fallbacks := scanVariableMatchesCounting(in)
	require.Len(t, matches, 128*1024)
	require.True(t, complete)
	require.Zero(t, fallbacks, "a complete marker must not take a looser reading")

	// The count has to see the fallback when there is one: a marker whose
	// argument holds a brace fails every stricter reading, so the loosest is
	// taken.
	_, _, fallbacks = scanVariableMatchesCounting(`{{sha256('{"method":"GET"}')}}`)
	require.NotZero(t, fallbacks, "an argument holding a brace must reach the loosest reading")

	// An opener with no closing pair reaches it too.
	_, _, fallbacks = scanVariableMatchesCounting(`{{md5('abc')`)
	require.NotZero(t, fallbacks, "an unclosed marker must reach the loosest reading")

	// Four times the text costs about four times the work. Both sizes are timed
	// on the same machine, so a loaded runner moves both.
	const unit = "{{md5('abc')}}"
	scan := func(count int) time.Duration {
		text := strings.Repeat(unit, count)
		best := time.Duration(1<<62 - 1)
		for range 3 {
			start := time.Now()
			require.Len(t, findVariableMatches(text), count)
			if elapsed := time.Since(start); elapsed < best {
				best = elapsed
			}
		}

		return best
	}

	small := scan(32 * 1024)
	large := scan(128 * 1024)
	require.Less(t, large, 8*small+50*time.Millisecond, "%v for 32Ki markers, %v for 128Ki markers", small, large)
}

// TestContainsUnresolvedNestedMarkerWithIgnoreList covers the check HTTP
// requests apply with their variable ignore list: a nested marker that was
// never filled has to be unresolved there too.
func TestContainsUnresolvedNestedMarkerWithIgnoreList(t *testing.T) {
	skip := map[string]interface{}{"region": struct{}{}}
	for _, expression := range []string{
		`{{md5('{{missing}}')}}`,
		`GET /?a={{md5('{{missing}}')}}`,
	} {
		t.Run(expression, func(t *testing.T) {
			require.Error(t, ContainsVariablesWithIgnoreList(skip, expression))
			require.Error(t, ContainsVariablesWithNames(skip, expression))
		})
	}
}

// TestContainsUnresolvedNestedMarker covers a marker that nests another one: the
// outer marker reads to its real closing pair, and the inner value was never
// set, so the request that carries it has to be skipped as unresolved. The call
// parses as a literal once the inner marker is read as text, which is why it was
// let through.
func TestContainsUnresolvedNestedMarker(t *testing.T) {
	for _, expression := range []string{
		`{{md5('{{missing}}')}}`,
		`GET /?a={{to_upper('{{missing}}')}}`,
	} {
		t.Run(expression, func(t *testing.T) {
			require.Error(t, ContainsUnresolvedVariables(expression), "a nested marker whose value was never set is unresolved")
		})
	}

	// The plain forms keep their answer.
	require.Error(t, ContainsUnresolvedVariables(`{{missing}}`))
	require.Error(t, ContainsUnresolvedVariables(`{{md5(missing)}}`))

	// A bare {{ in a string literal opens nothing: it is text the literal
	// carries, so the call around it is still solved from literals, as on dev.
	for _, expression := range []string{
		`{{to_lower("{{")}}`,
		`{{concat("a{{","b")}}`,
		// The marker's match text carries the quote that follows it, so a
		// check that read the match text lost the marker's own closing pair and
		// counted the quote's pair as the inner marker's close.
		`{{to_lower('{{')}}"`,
	} {
		t.Run(expression, func(t *testing.T) {
			require.NoError(t, ContainsUnresolvedVariables(expression), "a literal {{ in an argument is not a nested marker")
		})
	}
}

// TestContainsUnresolvedVariablesIgnoresTargetExpressions covers request bodies
// that carry the target application's own templating. A body such as an n8n
// expression holds a lone } inside the braces, and reading that as a key we
// failed to resolve skips a request whose variables were all filled.
func TestContainsUnresolvedVariablesIgnoresTargetExpressions(t *testing.T) {
	for _, body := range []string{
		"POST / HTTP/1.1\n\n{\"code\":\"{{ (function() { return 1; })() }}\"}",
		`{"code":"{{ $json.items.map(i => { return i.id }) }}"}`,
	} {
		require.NoError(t, ContainsUnresolvedVariables(body), body)
	}

	// A placeholder the renderer would look up is still reported.
	require.Error(t, ContainsUnresolvedVariables("prefix {{missing}} suffix"))
}

// TestUnresolvedKeepsADSLExpressionThatHoldsABrace pins the exemption to text
// that is not an expression: a call such as replace(myresolver, "}}", "") holds
// a closing brace and a parenthesis, and it still has to be deferred for
// evaluation.
func TestUnresolvedKeepsADSLExpressionThatHoldsABrace(t *testing.T) {
	require.Error(t, ContainsUnresolvedVariables("myresolver: {{replace(myresolver, '}}', '')}}"))
	require.NoError(t, ContainsUnresolvedVariables("body: {{foo} bar}}"))
}

// TestTargetTemplatingIsSkippedByEveryChecker pins the exemption in all three
// checks that classify a marker: a signed request is checked with the ignore
// list, so a body that is the target's own templating must not be reported
// there either, while a call that has to be evaluated still is.
func TestTargetTemplatingIsSkippedByEveryChecker(t *testing.T) {
	n8n := `body: {{ (function() { var require = this.process.mainModule.require; return 1; })() }}`
	call := `myresolver: {{replace(myresolver, '}}', '')}}`

	require.NoError(t, ContainsVariablesWithIgnoreList(map[string]interface{}{}, n8n))
	require.Error(t, ContainsVariablesWithIgnoreList(map[string]interface{}{}, call))

	require.NoError(t, ContainsVariablesWithNames(map[string]interface{}{}, n8n))
	require.Error(t, ContainsVariablesWithNames(map[string]interface{}{}, call))
}
