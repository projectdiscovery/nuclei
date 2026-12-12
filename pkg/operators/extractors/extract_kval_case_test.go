package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A case-insensitive kval extractor matches its keys without regard to case.
// It must still return the value as the response carried it.
func TestExtractKvalCaseInsensitiveKeepsValueCase(t *testing.T) {
	e := &Extractor{Type: ExtractorTypeHolder{ExtractorType: KValExtractor}, KVal: []string{"Session_ID"}, CaseInsensitive: true}
	require.NoError(t, e.CompileExtractors())

	got := e.ExtractKval(map[string]interface{}{"session_id": "AbC123xYz", "other": "Keep"})
	require.Equal(t, map[string]struct{}{"AbC123xYz": {}}, got)
}

func TestExtractKvalCaseInsensitiveMatchesMixedCaseKey(t *testing.T) {
	e := &Extractor{Type: ExtractorTypeHolder{ExtractorType: KValExtractor}, KVal: []string{"session_id"}, CaseInsensitive: true}
	require.NoError(t, e.CompileExtractors())

	got := e.ExtractKval(map[string]interface{}{"Session_ID": "AbC123xYz"})
	require.Equal(t, map[string]struct{}{"AbC123xYz": {}}, got)
}
