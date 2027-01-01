package operators

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/stretchr/testify/require"
)

func TestExecuteIgnoresEmptyRegexExtraction(t *testing.T) {
	ops := &Operators{Extractors: []*extractors.Extractor{{
		Name:       "ver",
		Internal:   true,
		Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
		Regex:      []string{`version(?:=(\d+))?`},
		RegexGroup: 1,
	}}}
	require.NoError(t, ops.Compile())

	extract := func(data map[string]interface{}, e *extractors.Extractor) map[string]struct{} {
		return e.ExtractRegex(data["body"].(string))
	}
	match := func(map[string]interface{}, *matchers.Matcher) (bool, []string) { return false, nil }

	res, _ := ops.Execute(map[string]interface{}{"body": "version"}, match, extract, false)
	// nothing was extracted, so there is no result to report
	if res != nil {
		require.Empty(t, res.DynamicValues["ver"], "an empty match was stored as a dynamic value")
		require.False(t, res.Extracted)
	}
}
