package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// newWordsMatcher compiles a word matcher with the given condition.
func newWordsMatcher(t *testing.T, condition string, words ...string) *Matcher {
	t.Helper()

	matcher := &Matcher{
		Type:      MatcherTypeHolder{MatcherType: WordsMatcher},
		Condition: condition,
		Words:     words,
	}
	require.NoError(t, matcher.CompileMatchers())

	return matcher
}

// TestMatchWordsSkipsWordsThatRenderEmpty pins that a word carrying a
// placeholder cannot become an always-true check. A template that writes
// words: ["{{token}}"] and runs with an empty token today searches the corpus
// for the empty string, which every response contains, so the matcher reports
// a finding on every target.
//
// A literally empty word is a different case and keeps its behavior: published
// templates use it as a deliberate always-true check.
func TestMatchWordsSkipsWordsThatRenderEmpty(t *testing.T) {
	t.Run("or condition skips the empty word", func(t *testing.T) {
		matcher := newWordsMatcher(t, "or", "{{token}}")

		matched, values := matcher.MatchWords("anything at all", map[string]interface{}{"token": ""})
		require.False(t, matched, "a word that rendered empty must not match every response")
		require.Empty(t, values)
	})

	t.Run("or condition keeps matching the other words", func(t *testing.T) {
		matcher := newWordsMatcher(t, "or", "needle", "{{token}}")

		matched, values := matcher.MatchWords("a needle here", map[string]interface{}{"token": ""})
		require.True(t, matched)
		require.Equal(t, []string{"needle"}, values)
	})

	t.Run("and condition fails on the empty word", func(t *testing.T) {
		matcher := newWordsMatcher(t, "and", "needle", "{{token}}")

		matched, values := matcher.MatchWords("a needle here", map[string]interface{}{"token": ""})
		require.False(t, matched, "an empty word cannot be satisfied under and")
		require.Empty(t, values)
	})

	t.Run("a word that renders to a value still matches", func(t *testing.T) {
		matcher := newWordsMatcher(t, "or", "{{token}}")

		matched, values := matcher.MatchWords("a needle here", map[string]interface{}{"token": "needle"})
		require.True(t, matched)
		require.Equal(t, []string{"needle"}, values)
	})

	t.Run("a literally empty word keeps its documented behavior", func(t *testing.T) {
		matcher := newWordsMatcher(t, "or", "")

		matched, _ := matcher.MatchWords("anything at all", nil)
		require.True(t, matched, "an empty word written in the template stays an always-true check")
	})

	t.Run("case insensitive matcher skips the empty word", func(t *testing.T) {
		// Two words over this corpus keep the matcher on the folded path: the
		// fold runs only when the words are few enough for it (match.go), and a
		// longer list would take the plain loop and never reach the guard.
		matcher := &Matcher{
			Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
			CaseInsensitive: true,
			Words:           []string{"{{token}}", "Needle"},
		}
		require.NoError(t, matcher.CompileMatchers())

		corpus := "A NEEDLE IN A LARGE HAYSTACK WITH MORE WORDS HERE AND THERE AND EVERYWHERE ELSE TOO"
		matched, values := matcher.MatchWords(corpus, map[string]interface{}{"token": ""})
		require.True(t, matched)
		require.NotContains(t, values, "")
	})
}

// TestCompileMatchersRejectsNegativeSize pins that a size value that can never
// equal a response length is refused at compile time. The length of a part is
// never negative, so a negative size is a check that silently never matches,
// which reads like the target not having the expected body.
func TestCompileMatchersRejectsNegativeSize(t *testing.T) {
	matcher := &Matcher{
		Type: MatcherTypeHolder{MatcherType: SizeMatcher},
		Size: []int{1024, -1},
	}
	err := matcher.CompileMatchers()
	require.Error(t, err)
	require.Contains(t, err.Error(), "size")
}

// TestCompileMatchersRejectsUnknownEncoding pins that an encoding spelling the
// compiler does not implement is an error. It used to be ignored, so the word
// kept its encoded form and could never match the bytes it describes, which
// reads like the response not carrying the pattern.
func TestCompileMatchersRejectsUnknownEncoding(t *testing.T) {
	for _, encoding := range []string{"base64", "HEX", "hex ", "utf8"} {
		t.Run(encoding, func(t *testing.T) {
			matcher := &Matcher{
				Type:     MatcherTypeHolder{MatcherType: WordsMatcher},
				Encoding: encoding,
				Words:    []string{"50494e47"},
			}
			err := matcher.CompileMatchers()
			require.Error(t, err)
			require.Contains(t, err.Error(), "encoding")
		})
	}

	t.Run("hex still decodes", func(t *testing.T) {
		matcher := &Matcher{
			Type:     MatcherTypeHolder{MatcherType: WordsMatcher},
			Encoding: "hex",
			Words:    []string{"50494e47"},
		}
		require.NoError(t, matcher.CompileMatchers())

		matched, _ := matcher.MatchWords("PING", nil)
		require.True(t, matched)
	})
}

// TestMatchWordsEmptyWordWithNegativeMatcher pins that the guard does not flip
// a negative matcher. A negative matcher inverts whatever the word search
// returns, so skipping the word there would turn "never matches" into "matches
// everything", which is the unconditional finding the guard removes for
// positive matchers.
func TestMatchWordsEmptyWordWithNegativeMatcher(t *testing.T) {
	matcher := newWordsMatcher(t, "or", "{{token}}")
	matcher.Negative = true

	matched, _ := matcher.MatchWords("anything at all", map[string]interface{}{"token": ""})
	require.False(t, matcher.Result(matched), "a negative matcher on an empty word must not match every response")
}
