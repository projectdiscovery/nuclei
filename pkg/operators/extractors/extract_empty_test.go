package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractRegexSkipsEmptyResults(t *testing.T) {
	compile := func(t *testing.T, group int, patterns ...string) *Extractor {
		e := &Extractor{
			Type:       ExtractorTypeHolder{ExtractorType: RegexExtractor},
			Regex:      patterns,
			RegexGroup: group,
		}
		require.NoError(t, e.CompileExtractors())
		return e
	}

	t.Run("optional group that did not participate", func(t *testing.T) {
		e := compile(t, 1, `version(?:=(\d+))?`)
		require.Empty(t, e.ExtractRegex("version"))
		require.Equal(t, map[string]struct{}{"12": {}}, e.ExtractRegex("version=12 version"))
	})
	t.Run("pattern that matches nothing", func(t *testing.T) {
		e := compile(t, 0, `x*`)
		require.Empty(t, e.ExtractRegex("abc"))
		require.Equal(t, map[string]struct{}{"xx": {}}, e.ExtractRegex("abxxc"))
	})
}
