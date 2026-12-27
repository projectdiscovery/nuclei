package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An integer above 2^53 has to survive extraction unchanged. Decoding the
// response into float64 rounds it, so a snowflake id or an 18-digit key comes
// back with different last digits than the response carried.
func TestExtractJSONKeepsLargeIntegers(t *testing.T) {
	e := &Extractor{Type: ExtractorTypeHolder{ExtractorType: JSONExtractor}, JSON: []string{".id"}}
	require.NoError(t, e.CompileExtractors())

	got := e.ExtractJSON(`{"id": 741234567890123456}`)
	require.Equal(t, map[string]struct{}{"741234567890123456": {}}, got)

	got = e.ExtractJSON(`{"id": 9007199254740993}`)
	require.Equal(t, map[string]struct{}{"9007199254740993": {}}, got)
}
