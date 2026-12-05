package operators

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/stretchr/testify/require"
)

// The extraction order must be stable between runs, including the value that
// is exposed to later requests as the plain variable name.
func TestExecuteExtractorOrderIsDeterministic(t *testing.T) {
	ops := &Operators{Extractors: []*extractors.Extractor{{
		Name:     "tokens",
		Internal: true,
		Type:     extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
		Regex:    []string{`tok-[a-z]+`},
	}, {
		Name:  "all",
		Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
		Regex: []string{`tok-[a-z]+`},
	}}}
	require.NoError(t, ops.Compile())

	extract := func(data map[string]interface{}, e *extractors.Extractor) map[string]struct{} {
		return e.ExtractRegex("tok-delta tok-alpha tok-charlie tok-bravo tok-echo")
	}
	want := []string{"tok-alpha", "tok-bravo", "tok-charlie", "tok-delta", "tok-echo"}
	for i := 0; i < 50; i++ {
		result, _ := ops.Execute(map[string]interface{}{}, nil, extract, false)
		require.Equal(t, want, result.OutputExtracts)
		require.Equal(t, want, result.Extracts["all"])
		require.Equal(t, want, result.DynamicValues["tokens"])
	}
}
