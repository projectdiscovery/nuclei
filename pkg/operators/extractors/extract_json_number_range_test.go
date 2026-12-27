package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A number float64 cannot hold is not an extraction. The decode into float64
// used to fail on it and yield nothing; with the number kept as text, gojq
// renders 1e400 as +Inf, which the response never carried, and a template that
// only extracts would report it or pass it on as an internal variable.
func TestExtractJSONSkipsANumberOutsideFloat64Range(t *testing.T) {
	tests := []struct {
		name     string
		query    string
		corpus   string
		expected []string
	}{
		{
			name:   "exponent above the float64 range",
			query:  ".id",
			corpus: `{"id":1e400}`,
		},
		{
			name:   "negative exponent below the float64 range",
			query:  ".id",
			corpus: `{"id":-1e400}`,
		},
		{
			name:   "out-of-range number nested in an object",
			query:  ".a.b",
			corpus: `{"a":{"b":1e400}}`,
		},
		{
			name:   "a repeated key does not hide the out-of-range token",
			query:  ".id",
			corpus: `{"id":1e400,"id":1}`,
		},
		{
			name:   "an integer too wide to keep costs nothing",
			query:  ".id",
			corpus: `{"id":` + wideInteger(400) + `}`,
		},
		{
			name:     "an integer wider than float64 keeps its digits",
			query:    ".id",
			corpus:   `{"id":12345678901234567890}`,
			expected: []string{"12345678901234567890"},
		},
		{
			name:     "a decimal inside the range is still extracted",
			query:    ".id",
			corpus:   `{"id":1.5}`,
			expected: []string{"1.5"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			extractor := &Extractor{
				Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
				JSON: []string{test.query},
			}
			require.NoError(t, extractor.CompileExtractors())

			results := extractor.ExtractJSON(test.corpus)

			if len(test.expected) == 0 {
				require.Empty(t, results)
				return
			}
			require.Len(t, results, len(test.expected))
			for _, value := range test.expected {
				require.Contains(t, results, value)
			}
		})
	}
}

// wideInteger builds a plain integer with the given number of digits.
func wideInteger(digits int) string {
	text := "1"
	for len(text) < digits {
		text += "0"
	}
	return text
}
