package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A word under encoding: hex that does not decode is text, not a byte pattern.
// It keeps the plain word fold on both sides, so it matches its own text in any
// casing, as it does on a plain word matcher. Only a word that decoded is folded
// on its ASCII letters alone, and the corpus is folded that way for it, so a hex
// matcher folds the corpus once for each kind of word.
func TestMatchWordsCaseInsensitiveHexTextWord(t *testing.T) {
	compile := func(t *testing.T, condition string, words ...string) *Matcher {
		m := &Matcher{
			Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
			Encoding:        "hex",
			CaseInsensitive: true,
			Condition:       condition,
			Words:           words,
		}
		require.NoError(t, m.CompileMatchers())
		return m
	}

	const (
		// Neither of these is valid hex, so neither decodes and both stay text.
		upperWord = "CAFÉ"
		lowerWord = "café"
		upperText = "x CAFÉ y"
		lowerText = "x café y"
		// The same two words hex encoded, so these do decode to bytes.
		upperHex = "434146c389" // CAFÉ, É is C3 89
		lowerHex = "636166c3a9" // café, é is C3 A9
	)

	t.Run("a non-hex word matches text that carries its uppercase letters", func(t *testing.T) {
		ok, matched := compile(t, "", upperWord).MatchWords(upperText, nil)
		require.True(t, ok)
		require.Equal(t, []string{lowerWord}, matched)
	})
	t.Run("a non-hex word matches text that carries its lowercase letters", func(t *testing.T) {
		ok, _ := compile(t, "", upperWord).MatchWords(lowerText, nil)
		require.True(t, ok)
	})
	t.Run("a lowercase non-hex word matches uppercase text", func(t *testing.T) {
		// Folding the word at compile time and the corpus on ASCII letters only
		// left the two sides describing different bytes, so this stopped matching.
		ok, _ := compile(t, "", lowerWord).MatchWords(upperText, nil)
		require.True(t, ok)
	})
	t.Run("a decoded hex word matches the bytes it carries", func(t *testing.T) {
		ok, matched := compile(t, "", upperHex).MatchWords(upperText, nil)
		require.True(t, ok)
		require.Equal(t, []string{"caf\u00c9"}, matched) // ASCII letters folded, É untouched
	})
	t.Run("a decoded hex word keeps the bytes above ASCII apart", func(t *testing.T) {
		ok, _ := compile(t, "", lowerHex).MatchWords(upperText, nil) // é is not É
		require.False(t, ok)

		ok, _ = compile(t, "", lowerHex).MatchWords(lowerText, nil)
		require.True(t, ok)
	})
	t.Run("a decoded word and a text word in one matcher", func(t *testing.T) {
		ok, matched := compile(t, "and", upperHex, lowerWord).MatchWords(upperText, nil)
		require.True(t, ok)
		require.Len(t, matched, 2)
	})
}
