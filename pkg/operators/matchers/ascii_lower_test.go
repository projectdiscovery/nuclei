package matchers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToLowerASCIIKeepsBytesAndCopiesOnce(t *testing.T) {
	input := "AB\xffC\xc3\x89" + strings.Repeat("D", 64)
	require.Equal(t, "ab\xffc\xc3\x89"+strings.Repeat("d", 64), toLowerASCII(input))

	lower := strings.Repeat("x", 64) + "\xff\xc3\x89"
	var got string
	allocs := testing.AllocsPerRun(100, func() {
		got = toLowerASCII(lower)
	})
	require.Equal(t, lower, got)
	require.Zero(t, allocs)

	upper := strings.Repeat("X", 64) + "\xff"
	allocs = testing.AllocsPerRun(100, func() {
		got = toLowerASCII(upper)
	})
	require.Equal(t, strings.Repeat("x", 64)+"\xff", got)
	require.LessOrEqual(t, allocs, 1.0)
}

func TestMatchWordsCaseInsensitiveHexCopiesCorpusOnce(t *testing.T) {
	m := &Matcher{
		Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
		Encoding:        "hex",
		CaseInsensitive: true,
		Words:           []string{"4142"},
	}
	require.NoError(t, m.CompileMatchers())

	data := map[string]interface{}{}
	measure := func(corpus string) float64 {
		var ok bool
		var matched []string
		allocs := testing.AllocsPerRun(100, func() {
			ok, matched = m.MatchWords(corpus, data)
		})
		require.True(t, ok)
		require.Equal(t, []string{"ab"}, matched)
		return allocs
	}
	// The lowercase corpus is not copied, so the difference is the one copy a
	// fold makes when the corpus has upper case letters.
	lowerAllocs := measure(strings.Repeat("x", 64) + "ab")
	upperAllocs := measure(strings.Repeat("x", 64) + "AB")
	require.LessOrEqual(t, upperAllocs, lowerAllocs+1.0)
}
