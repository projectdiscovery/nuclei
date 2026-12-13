package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A DSL expression that fails to evaluate must not discard the results of the
// other expressions of the same extractor.
func TestExtractor_ExtractDSLContinuesAfterEvaluationError(t *testing.T) {
	e := &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: DSLExtractor},
		DSL:  []string{`to_upper("first")`, `base64_decode("%%%")`, `to_upper("third")`},
	}
	require.NoError(t, e.CompileExtractors())

	got := e.ExtractDSL(map[string]interface{}{})
	require.Equal(t, map[string]struct{}{"FIRST": {}, "THIRD": {}}, got)
}

func TestExtractor_ExtractDSLErrorFirstKeepsLater(t *testing.T) {
	e := &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: DSLExtractor},
		DSL:  []string{`base64_decode("%%%")`, `to_upper("later")`},
	}
	require.NoError(t, e.CompileExtractors())

	got := e.ExtractDSL(map[string]interface{}{})
	require.Equal(t, map[string]struct{}{"LATER": {}}, got)
}
