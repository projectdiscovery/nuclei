package extractors

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A JSON integer wider than 2^53 does not survive a float64 round trip. The
// extractor used to decode with float64, so an id such as a Discord or
// Twitter snowflake came back with its last digits changed.
func TestExtractJSONKeepsIntegersExact(t *testing.T) {
	tests := []struct {
		name   string
		corpus string
		query  string
		want   []string
	}{
		{"small integer", `{"v":42}`, ".v", []string{"42"}},
		{"two to the fifty third plus one", `{"n":9007199254740993}`, ".n", []string{"9007199254740993"}},
		{"eighteen digit id", `{"id":741234567890123456}`, ".id", []string{"741234567890123456"}},
		{"twenty digit id", `{"id":12345678901234567890}`, ".id", []string{"12345678901234567890"}},
		{"negative twenty digit id", `{"id":-12345678901234567890}`, ".id", []string{"-12345678901234567890"}},
		{"nested id", `{"user":{"id":741234567890123456}}`, ".user.id", []string{"741234567890123456"}},
		{"id in an array", `{"ids":[1,741234567890123456]}`, ".ids[]", []string{"1", "741234567890123456"}},
		{"float keeps its value", `{"v":1.5}`, ".v", []string{"1.5"}},
		{"exponent keeps its value", `{"v":1e20}`, ".v", []string{"100000000000000000000"}},
		{"integer written as a float", `{"v":1.0}`, ".v", []string{"1"}},
		{"id sent as a string", `{"id":"741234567890123456"}`, ".id", []string{"741234567890123456"}},
		{"exponent too large for a float", `{"v":1e400}`, ".v", nil},
		{"negative exponent too large for a float", `{"v":-1e400}`, ".v", nil},
		{"id next to an overflowing exponent", `{"v":1e400,"id":741234567890123456}`, ".id", []string{"741234567890123456"}},
		{"composite result carrying an overflowing exponent", `{"v":1e400}`, ".", nil},
		{"array result carrying an overflowing exponent", `{"v":[1e400]}`, ".v", nil},
		{"integer at the length bound", `{"v":1` + strings.Repeat("0", 1023) + `}`, ".v", []string{"1" + strings.Repeat("0", 1023)}},
		{"integer past the length bound", `{"v":1` + strings.Repeat("0", 1024) + `,"id":"x"}`, ".id", nil},
		{"nested negative integer past the length bound", `{"a":[{"v":-1` + strings.Repeat("0", 1024) + `}],"id":"x"}`, ".id", nil},
		{"long mantissa with an exponent past the length bound", `{"v":1` + strings.Repeat("7", 1100) + `e5,"id":"x"}`, ".id", nil},
		{"long mantissa with a fraction and an overflowing exponent", `{"v":1` + strings.Repeat("7", 1100) + `.5e999,"id":"x"}`, ".id", nil},
		{"long mantissa with a negative exponent past the length bound", `{"v":1` + strings.Repeat("7", 1100) + `e-5,"id":"x"}`, ".id", nil},
		{"long integer part followed by a fraction", `{"v":1` + strings.Repeat("7", 1100) + `.5,"id":"x"}`, ".id", nil},
		{"long fraction with a small exponent", `{"v":1.` + strings.Repeat("0", 2000) + `e2,"id":"x"}`, ".id", []string{"x"}},
		{"long decimal is not an integer", `{"v":1.` + strings.Repeat("0", 2000) + `,"id":"x"}`, ".id", []string{"x"}},
		{"trailing text after the document", `{"id":1} garbage`, ".id", nil},
		{"second document after the first", `{"id":1}{"id":2}`, ".id", nil},
		{"trailing whitespace is not content", "{\"id\":1}  \n\t", ".id", []string{"1"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			extractor := &Extractor{
				Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
				JSON: []string{test.query},
			}
			require.NoError(t, extractor.CompileExtractors())

			got := extractor.ExtractJSON(test.corpus)
			require.Len(t, got, len(test.want))
			for _, want := range test.want {
				_, ok := got[want]
				require.Truef(t, ok, "extracted %v, want it to contain %q", keys(got), want)
			}
		})
	}
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
