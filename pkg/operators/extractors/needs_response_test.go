package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The extractor side follows the same rule as the matcher side: a regex reads the
// response only through a template marker, a DSL expression only as a variable,
// and a kval key only when the key is the response itself. Literal text that
// happens to contain the word does not force the full response to be built.
func TestExtractorNeedsResponseOnlyForRealResponseReads(t *testing.T) {
	tests := []struct {
		name      string
		extractor *Extractor
		want      bool
	}{
		{"regex that merely contains the word", &Extractor{
			Type:  ExtractorTypeHolder{ExtractorType: RegexExtractor},
			Regex: []string{`response: (\w+)`},
		}, false},
		{"dsl string literal that merely contains the word", &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: DSLExtractor},
			DSL:  []string{`to_upper('response')`},
		}, false},
		{"regex marker reading the response", &Extractor{
			Type:  ExtractorTypeHolder{ExtractorType: RegexExtractor},
			Regex: []string{`{{response}}`},
		}, true},
		{"dsl variable", &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: DSLExtractor},
			DSL:  []string{`contains(response, 'admin')`},
		}, true},
		{"kval key that is the response", &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: KValExtractor},
			KVal: []string{"response"},
		}, true},
		{"kval key that is a header", &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: KValExtractor},
			KVal: []string{"content_type"},
		}, false},
		{"part numbered response", &Extractor{
			Type:  ExtractorTypeHolder{ExtractorType: RegexExtractor},
			Part:  "response_2",
			Regex: []string{`admin`},
		}, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, test.extractor.CompileExtractors())
			require.Equal(t, test.want, test.extractor.NeedsResponse())
		})
	}
}
