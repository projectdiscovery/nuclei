package expressions

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// referenceEvaluate is the render this package used before the text was walked
// once: every expression span first, then the parts between them replaced one
// by one. It is kept here so the single walk can be compared against it.
func referenceEvaluate(data string, base map[string]interface{}, ctx *dsl.EvalContext) (string, error) {
	spans, err := findExpressionSpans(data, marker.ParenthesisOpen, marker.ParenthesisClose, base)
	if err != nil {
		return data, err
	}
	if len(spans) == 0 {
		return replacer.Replace(data, base), nil
	}

	var (
		builder strings.Builder
		last    int
	)

	builder.Grow(len(data))

	for _, span := range spans {
		result, err := evaluateExpression(span.expression, base, ctx)
		if err != nil {
			return data, err
		}

		builder.WriteString(replacer.Replace(data[last:span.start], base))
		builder.WriteString(result)

		last = span.end
	}

	builder.WriteString(replacer.Replace(data[last:], base))

	return builder.String(), nil
}

func renderCorpus() []string {
	return []string{
		"",
		"plain text without markers",
		"{{hostname}}",
		"{{BaseURL}}/path?x={{randstr}}",
		"{{to_upper('a')}}",
		"{{md5('a}}b')}}",
		"{{concat('{{', '}}')}}",
		"{{hostname}}{{randstr}}{{username}}",
		"{{hostname}}{{to_lower(username)}}",
		"{{to_lower(username)}}{{hostname}}",
		"prefix {{hostname}} middle {{to_upper(username)}} suffix {{randstr}}",
		"{{md5('{{hostname}}')}}",
		"{{to_upper('{{hostname}}')}} and {{randstr}}",
		"{{ hostname }}",
		"{{2+2}}",
		"{{}}",
		"{{hostname",
		"}}{{",
		"{{unknown}}",
		"{{unknown}}{{hostname}}",
		"%7B%7Bhostname%7D%7D",
		"{{hostname}}-{{status_code}}",
		"a {{hostname}} b {{to_lower(username)}} c {{unknown}} d",
		"{{a}}{{b}}{{c}}",
		"{{to_lower(username)}}&{{hex_encode('abc')}}",
		strings.Repeat("{{hostname}}", 50),
		strings.Repeat("{{hostname}}{{to_upper('a')}}", 30),
		"{{hostname}}§randstr§",
		"§randstr§{{to_upper('a')}}",
		"{{contains(body, 'a}}b')}}",
		// A key in the values can start inside the text and run past an
		// expression that starts there too. Each gap is replaced on its own, so
		// the key never reaches over the expression: it renders as §x USER y§.
		"§x {{to_upper(username)}} y§",
	}
}

func renderBases() []map[string]interface{} {
	return []map[string]interface{}{
		nil,
		{},
		{
			"hostname":                   "example.com",
			"BaseURL":                    "https://example.com",
			"randstr":                    "abc",
			"username":                   "user",
			"status_code":                200,
			"body":                       "a}}b",
			"a":                          "A",
			"b":                          "B",
			"c":                          "C",
			"x {{to_upper(username)}} y": "V",
		},
		{
			"hostname": "example.com",
			"a":        "A",
		},
	}
}

// TestEvaluateMatchesReferenceRender covers the single walk: for every text and
// every set of values it must render what the two-pass render rendered.
func TestEvaluateMatchesReferenceRender(t *testing.T) {
	for _, text := range renderCorpus() {
		for i, base := range renderBases() {
			t.Run(text, func(t *testing.T) {
				want, wantErr := referenceEvaluate(text, base, nil)
				got, gotErr := evaluate(text, base, nil)

				require.Equal(t, wantErr != nil, gotErr != nil, "base %d", i)
				require.Equal(t, want, got, "base %d", i)
			})
		}
	}
}

// TestEvaluateMatchesReferenceRenderWithOptions covers the same texts with the
// scan authority the render path carries.
func TestEvaluateMatchesReferenceRenderWithOptions(t *testing.T) {
	ctx := &dsl.EvalContext{Options: &types.Options{RestrictLocalNetworkAccess: true}}
	base := map[string]interface{}{"hostname": "example.com", "username": "user", "randstr": "abc"}

	for _, text := range renderCorpus() {
		want, wantErr := referenceEvaluate(text, base, ctx)
		got, gotErr := evaluate(text, base, ctx)

		require.Equal(t, wantErr != nil, gotErr != nil, text)
		require.Equal(t, want, got, text)
	}
}

// TestEvaluateKeepsUnresolvedMarkers covers the placeholder that names nothing:
// it stays in the text, and the marker after it still resolves.
func TestEvaluateKeepsUnresolvedMarkers(t *testing.T) {
	result, err := evaluate("a {{unknown}} b {{hostname}} c", map[string]interface{}{"hostname": "example.com"}, nil)
	require.NoError(t, err)
	require.Equal(t, "a {{unknown}} b example.com c", result)
}

// TestEvaluateDoesNotRescanValues covers a value that looks like a marker: it is
// inserted as data and not rendered again.
func TestEvaluateDoesNotRescanValues(t *testing.T) {
	result, err := evaluate("{{hostname}} {{to_upper(username)}}", map[string]interface{}{
		"hostname": "{{username}}",
		"username": "user",
	}, nil)
	require.NoError(t, err)
	require.Equal(t, "{{username}} USER", result)
}

func BenchmarkEvaluateSinglePass(b *testing.B) {
	base := map[string]interface{}{"BaseURL": "https://example.com", "hostname": "example.com", "randstr": "abc"}
	text := "GET {{BaseURL}}/a/{{hostname}}/b?x={{randstr}}&y={{hostname}}&z={{randstr}} HTTP/1.1\r\nHost: {{hostname}}\r\nAccept: */*\r\n"

	b.ReportAllocs()
	for b.Loop() {
		if _, err := Evaluate(text, base); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEvaluateLargeGaps(b *testing.B) {
	base := map[string]interface{}{"hostname": "example.com", "username": "user", "randstr": "abc"}
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 2000) // ~54 KB
	text := filler + "{{hostname}}" + filler + "{{to_upper(username)}}" + filler

	b.ReportAllocs()
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		if _, err := Evaluate(text, base); err != nil {
			b.Fatal(err)
		}
	}
}
