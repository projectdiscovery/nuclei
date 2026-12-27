package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The rationale for skipping nil values lives in ExtractKval.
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
