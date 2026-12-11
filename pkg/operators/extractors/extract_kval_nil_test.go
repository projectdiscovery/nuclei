package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A kval key that is present with a nil value carries nothing. It is the map
// equivalent of a field the response never sent: types.ToString(nil) is "",
// which would be recorded as an empty extraction. A key that is present and
// empty is still an extraction, the same way a present but empty xpath
// attribute is.
func TestExtractKvalSkipsNilValues(t *testing.T) {
	compile := func(t *testing.T) *Extractor {
		e := &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: KValExtractor},
			KVal: []string{"x_frame_options"},
		}
		require.NoError(t, e.CompileExtractors())
		return e
	}

	t.Run("key present with a nil value", func(t *testing.T) {
		require.Empty(t, compile(t).ExtractKval(map[string]interface{}{"x_frame_options": nil}))
	})
	t.Run("key absent", func(t *testing.T) {
		require.Empty(t, compile(t).ExtractKval(map[string]interface{}{"server": "nginx"}))
	})
	t.Run("key present but empty is an extraction", func(t *testing.T) {
		require.Equal(t, map[string]struct{}{"": {}}, compile(t).ExtractKval(map[string]interface{}{"x_frame_options": ""}))
	})
	t.Run("key present with a value", func(t *testing.T) {
		require.Equal(t, map[string]struct{}{"DENY": {}}, compile(t).ExtractKval(map[string]interface{}{"x_frame_options": "DENY"}))
	})
	t.Run("case-insensitive keys keep the same rule", func(t *testing.T) {
		e := &Extractor{
			Type:            ExtractorTypeHolder{ExtractorType: KValExtractor},
			KVal:            []string{"x_frame_options"},
			CaseInsensitive: true,
		}
		require.NoError(t, e.CompileExtractors())
		require.Empty(t, e.ExtractKval(map[string]interface{}{"X_Frame_Options": nil}))
		require.Equal(t, map[string]struct{}{"DENY": {}}, e.ExtractKval(map[string]interface{}{"X_Frame_Options": "DENY"}))
	})
}
