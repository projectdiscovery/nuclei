package matchers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A matcher that is compiled a second time must end up with the compiled values
// of a single compile, whatever the caller does after the first one.
func TestCompileMatchersTwiceKeepsOneCopyOfEachValue(t *testing.T) {
	t.Run("regex", func(t *testing.T) {
		matcher := &Matcher{
			Type:  MatcherTypeHolder{MatcherType: RegexMatcher},
			Regex: []string{"^abc$", "def"},
		}
		require.NoError(t, matcher.CompileMatchers())
		require.NoError(t, matcher.CompileMatchers())
		require.Len(t, matcher.regexCompiled, 2)

		matched, matches := matcher.MatchRegex("abcdef")
		require.True(t, matched)
		require.Equal(t, []string{"def"}, matches)
	})

	t.Run("regex with offset", func(t *testing.T) {
		offset := 1
		matcher := &Matcher{
			Type:   MatcherTypeHolder{MatcherType: RegexMatcher},
			Regex:  []string{"bc"},
			Offset: &offset,
		}
		require.NoError(t, matcher.CompileMatchers())
		require.NoError(t, matcher.CompileMatchers())
		require.Len(t, matcher.offsetRegexCompiled, 1)

		matched, _ := matcher.MatchRegex("abc")
		require.True(t, matched)
	})

	t.Run("binary", func(t *testing.T) {
		matcher := &Matcher{
			Type:   MatcherTypeHolder{MatcherType: BinaryMatcher},
			Binary: []string{"414243"},
		}
		require.NoError(t, matcher.CompileMatchers())
		require.NoError(t, matcher.CompileMatchers())
		require.Equal(t, []string{"ABC"}, matcher.binaryDecoded)
	})

	t.Run("dsl", func(t *testing.T) {
		matcher := &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{"status_code == 200"},
		}
		require.NoError(t, matcher.CompileMatchers())
		require.NoError(t, matcher.CompileMatchers())
		require.Len(t, matcher.dslCompiled, 1)
	})
}

// A hex word is decoded once. A second compile must not decode the decoded
// bytes again: the word "4142" is "AB" after one compile, and 0xAB is not what
// the template wrote.
func TestCompileMatchersTwiceDecodesHexWordOnce(t *testing.T) {
	matcher := &Matcher{
		Type:     MatcherTypeHolder{MatcherType: WordsMatcher},
		Words:    []string{"4142", "xfiles"},
		Encoding: "hex",
	}
	require.NoError(t, matcher.CompileMatchers())
	require.NoError(t, matcher.CompileMatchers())

	require.Equal(t, []string{"AB", "xfiles"}, matcher.Words)
	require.Equal(t, []bool{true, false}, matcher.hexWords)

	matched, _ := matcher.MatchWords("the AB file", nil)
	require.True(t, matched)
}

// Case folding happens once as well, and the folded word still matches.
func TestCompileMatchersTwiceFoldsWordsOnce(t *testing.T) {
	matcher := &Matcher{
		Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
		Words:           []string{"ADMIN"},
		CaseInsensitive: true,
	}
	require.NoError(t, matcher.CompileMatchers())
	require.NoError(t, matcher.CompileMatchers())

	require.Equal(t, []string{"admin"}, matcher.Words)
	matched, _ := matcher.MatchWords("Welcome Admin", nil)
	require.True(t, matched)
}

// A value copy of a compiled matcher must compile to the same values as the
// original instead of stacking a second set on top of the first, since a copy
// carries the compiled slices it was made from.
func TestCompileMatchersAfterValueCopy(t *testing.T) {
	original := &Matcher{
		Type:  MatcherTypeHolder{MatcherType: RegexMatcher},
		Regex: []string{"^abc$", "def"},
	}
	require.NoError(t, original.CompileMatchers())

	copied := *original
	require.NoError(t, copied.CompileMatchers())
	require.Len(t, copied.regexCompiled, 2)
	require.Len(t, original.regexCompiled, 2)
}

// The edge cases of a second compile: nothing to compile, a word that is not
// ASCII, a word written empty, and a corpus far larger than a response header.
func TestCompileMatchersTwiceEdgeCases(t *testing.T) {
	t.Run("no words is rejected both times", func(t *testing.T) {
		matcher := &Matcher{Type: MatcherTypeHolder{MatcherType: WordsMatcher}, Encoding: "hex"}
		require.Error(t, matcher.CompileMatchers())
		require.Error(t, matcher.CompileMatchers())
		require.Empty(t, matcher.Words)
		require.Empty(t, matcher.hexWords)
	})

	t.Run("empty word is kept as written", func(t *testing.T) {
		matcher := &Matcher{
			Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
			Words:           []string{"", "ADMIN"},
			CaseInsensitive: true,
		}
		require.NoError(t, matcher.CompileMatchers())
		require.NoError(t, matcher.CompileMatchers())
		require.Equal(t, []string{"", "admin"}, matcher.Words)
	})

	t.Run("unicode word folds once", func(t *testing.T) {
		matcher := &Matcher{
			Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
			Words:           []string{"ÜBER"},
			CaseInsensitive: true,
		}
		require.NoError(t, matcher.CompileMatchers())
		require.NoError(t, matcher.CompileMatchers())
		require.Equal(t, []string{"über"}, matcher.Words)

		matched, _ := matcher.MatchWords("Grüße, über alles", nil)
		require.True(t, matched)
	})

	t.Run("large corpus", func(t *testing.T) {
		matcher := &Matcher{
			Type:     MatcherTypeHolder{MatcherType: WordsMatcher},
			Words:    []string{"4142"},
			Encoding: "hex",
		}
		require.NoError(t, matcher.CompileMatchers())
		require.NoError(t, matcher.CompileMatchers())

		corpus := strings.Repeat("filler ", 32*1024) + "AB" + strings.Repeat(" tail", 32*1024)
		matched, _ := matcher.MatchWords(corpus, nil)
		require.True(t, matched)
	})

	t.Run("invalid regex reports the error both times", func(t *testing.T) {
		matcher := &Matcher{
			Type:  MatcherTypeHolder{MatcherType: RegexMatcher},
			Regex: []string{"("},
		}
		require.Error(t, matcher.CompileMatchers())
		require.Error(t, matcher.CompileMatchers())
		require.Empty(t, matcher.regexCompiled)
	})
}
