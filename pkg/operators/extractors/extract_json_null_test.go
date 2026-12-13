package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestExtractJSONSkipsNullValues pins the rule that a json extractor reports
// values the response carries, and a null is the absence of a value.
//
// A jq query yields nil both for an explicit null and for a key that is not
// there at all. Recording that as an empty extraction is indistinguishable
// from extracting an empty string the response really carried, and for an
// extractor-only template it prints a result the response never had.
func TestExtractJSONSkipsNullValues(t *testing.T) {
	tests := []struct {
		name     string
		query    string
		corpus   string
		expected []string
	}{
		{
			name:     "explicit null is not an extraction",
			query:    ".a",
			corpus:   `{"a":null}`,
			expected: nil,
		},
		{
			name:     "missing key is not an extraction",
			query:    ".a",
			corpus:   `{"b":1}`,
			expected: nil,
		},
		{
			name:     "null inside an iterated array is not an extraction",
			query:    ".items[].id",
			corpus:   `{"items":[{"id":1},{"id":null},{"id":2}]}`,
			expected: []string{"1", "2"},
		},
		{
			name:     "null element of an array is not an extraction",
			query:    ".[]",
			corpus:   `[null,1]`,
			expected: []string{"1"},
		},
		{
			name:     "an empty string the response carries is still an extraction",
			query:    ".a",
			corpus:   `{"a":""}`,
			expected: []string{""},
		},
		{
			name:     "zero is a value",
			query:    ".a",
			corpus:   `{"a":0}`,
			expected: []string{"0"},
		},
		{
			name:     "false is a value",
			query:    ".a",
			corpus:   `{"a":false}`,
			expected: []string{"false"},
		},
		{
			name:     "an object result is still an extraction",
			query:    ".a",
			corpus:   `{"a":{"b":1}}`,
			expected: []string{`{"b":1}`},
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
