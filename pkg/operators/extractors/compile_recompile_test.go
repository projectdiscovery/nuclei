package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An extractor that is compiled a second time must end up with the compiled
// values of a single compile, whatever the caller does after the first one.
func TestCompileExtractorsTwiceKeepsOneCopyOfEachValue(t *testing.T) {
	t.Run("regex", func(t *testing.T) {
		e := &Extractor{
			Type:  ExtractorTypeHolder{ExtractorType: RegexExtractor},
			Regex: []string{"token=([a-z]+)"},
		}
		require.NoError(t, e.CompileExtractors())
		require.NoError(t, e.CompileExtractors())
		require.Len(t, e.regexCompiled, 1)
		require.Equal(t, map[string]struct{}{"token=abc": {}}, e.ExtractRegex("token=abc"))
	})

	t.Run("json", func(t *testing.T) {
		e := &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
			JSON: []string{".id"},
		}
		require.NoError(t, e.CompileExtractors())
		require.NoError(t, e.CompileExtractors())
		require.Len(t, e.jsonCompiled, 1)
		require.Equal(t, map[string]struct{}{"7": {}}, e.ExtractJSON(`{"id":7}`))
	})

	t.Run("dsl", func(t *testing.T) {
		e := &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: DSLExtractor},
			DSL:  []string{"status_code"},
		}
		require.NoError(t, e.CompileExtractors())
		require.NoError(t, e.CompileExtractors())
		require.Len(t, e.dslCompiled, 1)
		require.Len(t, e.dslMarkers, 1)
		require.Equal(t, map[string]struct{}{"200": {}}, e.ExtractDSL(map[string]interface{}{"status_code": 200}))
	})
}

// A value copy of a compiled extractor must compile to the same values as the
// original instead of stacking a second set on top of the first, since a copy
// carries the compiled slices it was made from.
func TestCompileExtractorsAfterValueCopy(t *testing.T) {
	original := &Extractor{
		Type:  ExtractorTypeHolder{ExtractorType: RegexExtractor},
		Regex: []string{"token=([a-z]+)"},
	}
	require.NoError(t, original.CompileExtractors())

	copied := *original
	require.NoError(t, copied.CompileExtractors())
	require.Len(t, copied.regexCompiled, 1)
	require.Len(t, original.regexCompiled, 1)
}

// The edge cases of a second compile: an extractor with no values to compile
// and one whose query cannot be compiled.
func TestCompileExtractorsTwiceEdgeCases(t *testing.T) {
	t.Run("no values", func(t *testing.T) {
		e := &Extractor{Type: ExtractorTypeHolder{ExtractorType: KValExtractor}, KVal: []string{}}
		require.Error(t, e.CompileExtractors())
		require.Error(t, e.CompileExtractors())
	})

	t.Run("invalid json query reports the error both times", func(t *testing.T) {
		e := &Extractor{Type: ExtractorTypeHolder{ExtractorType: JSONExtractor}, JSON: []string{".["}}
		require.Error(t, e.CompileExtractors())
		require.Error(t, e.CompileExtractors())
		require.Empty(t, e.jsonCompiled)
	})

	t.Run("unicode kval key folds once", func(t *testing.T) {
		e := &Extractor{
			Type:            ExtractorTypeHolder{ExtractorType: KValExtractor},
			KVal:            []string{"ÜBER"},
			CaseInsensitive: true,
		}
		require.NoError(t, e.CompileExtractors())
		require.NoError(t, e.CompileExtractors())
		require.Equal(t, []string{"über"}, e.KVal)
		require.Equal(t, map[string]struct{}{"x": {}}, e.ExtractKval(map[string]interface{}{"ÜBER": "x"}))
	})
}
