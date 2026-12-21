package operators

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
)

// newWordOperator builds the operator set most templates carry: one word
// matcher over the body and no extractors.
func newWordOperator(b *testing.B, word string) *Operators {
	b.Helper()

	operators := &Operators{
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{word},
			Part:  "body",
		}},
	}
	if err := operators.Compile(); err != nil {
		b.Fatal(err)
	}
	return operators
}

func wordMatch(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	return matcher.MatchWords(data["body"].(string), data)
}

func noExtract(map[string]interface{}, *extractors.Extractor) map[string]struct{} {
	return nil
}

// A match and a miss take different paths through Execute, and the maps it
// builds are the same either way.
func BenchmarkExecuteWordMatch(b *testing.B) {
	operators := newWordOperator(b, "admin")
	data := map[string]interface{}{"body": "welcome to the admin panel"}
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		operators.Execute(data, wordMatch, noExtract, false)
	}
}

func BenchmarkExecuteWordMiss(b *testing.B) {
	operators := newWordOperator(b, "admin")
	data := map[string]interface{}{"body": "nothing of interest here"}
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		operators.Execute(data, wordMatch, noExtract, false)
	}
}
