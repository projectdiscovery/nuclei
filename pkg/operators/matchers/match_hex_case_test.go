package matchers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A hex-encoded word is a byte pattern, so case-insensitive matching folds its
// ASCII letters only. Folding it with strings.ToLower reads the decoded bytes as
// UTF-8, which replaces a byte above 0x7F that is not part of a valid sequence
// with U+FFFD and remaps the ones that are. The pattern then describes different
// bytes than the template encoded: it misses a response that carries them, and
// matches one that carries any other invalid byte, because both sides collapse
// to U+FFFD.
func TestMatchWordsCaseInsensitiveHexKeepsBytesAboveASCII(t *testing.T) {
	compile := func(t *testing.T, words ...string) *Matcher {
		m := &Matcher{
			Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
			Encoding:        "hex",
			CaseInsensitive: true,
			Words:           words,
		}
		require.NoError(t, m.CompileMatchers())
		return m
	}
	// The corpus is long enough to take the fold paths a plain word matcher uses.
	pad := strings.Repeat("x", 64)

	t.Run("byte above 0x7F inside a valid rune", func(t *testing.T) {
		// 0x8A alone is not valid UTF-8, so it used to become U+FFFD, while the
		// same byte inside U+008A (C2 8A) survived the corpus fold.
		ok, matched := compile(t, "8a").MatchWords(pad+"\xc2\x8a"+"end", nil)
		require.True(t, ok)
		require.Equal(t, []string{"\x8a"}, matched)
	})
	t.Run("the same invalid byte still matches", func(t *testing.T) {
		ok, matched := compile(t, "ff").MatchWords("xx\xffyy", nil)
		require.True(t, ok)
		require.Equal(t, []string{"\xff"}, matched)
	})
	t.Run("a different invalid byte does not match", func(t *testing.T) {
		// Both bytes used to collapse to U+FFFD, so this matched a response that
		// does not carry the pattern at all.
		ok, _ := compile(t, "ff").MatchWords("xx\xfeyy", nil)
		require.False(t, ok)
	})
	t.Run("ascii letters are still folded", func(t *testing.T) {
		ok, matched := compile(t, "4b4a").MatchWords("kj", nil) // "KJ"
		require.True(t, ok)
		require.Equal(t, []string{"kj"}, matched)
	})
	t.Run("bytes above 0x7F are compared exactly", func(t *testing.T) {
		ok, matched := compile(t, "c389").MatchWords("\xc3\x89", nil) // "É" as encoded
		require.True(t, ok)
		require.Equal(t, []string{"\xc3\x89"}, matched)

		ok, _ = compile(t, "c389").MatchWords("\xc3\xa9", nil) // "é" is other bytes
		require.False(t, ok)
	})
	t.Run("a hex word carrying a marker keeps its case", func(t *testing.T) {
		// The word decodes to {{base64('Admin')}}, which renders QWRtaW4=. Folding
		// it at compile time folded the marker's argument, so it rendered the
		// base64 of "admin" and stopped matching a body that carries the real one.
		const word = "7b7b626173653634282741646d696e27297d7d"
		ok, _ := compile(t, word).MatchWords("body QWRtaW4= end", nil)
		require.True(t, ok)

		ok, _ = compile(t, word).MatchWords("body YWRtaW4= end", nil)
		require.False(t, ok)
	})
	t.Run("a plain word matcher still folds unicode", func(t *testing.T) {
		m := &Matcher{
			Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
			CaseInsensitive: true,
			Words:           []string{"café"},
		}
		require.NoError(t, m.CompileMatchers())
		ok, _ := m.MatchWords("le CAFÉ noir", nil)
		require.True(t, ok)
	})
}

// With Offset set the corpus is not folded, so a hex word is compared in place.
// It must fold only ASCII letters there too, or a different invalid byte at the
// offset would match, since EqualFold reads every invalid byte as U+FFFD.
func TestMatchWordsCaseInsensitiveHexAtOffset(t *testing.T) {
	offset := 2
	compile := func(t *testing.T, word string) *Matcher {
		m := &Matcher{
			Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
			Encoding:        "hex",
			CaseInsensitive: true,
			Words:           []string{word},
			Offset:          &offset,
		}
		require.NoError(t, m.CompileMatchers())
		return m
	}

	ok, _ := compile(t, "ff").MatchWords("xx\xffyy", nil)
	require.True(t, ok)
	ok, _ = compile(t, "ff").MatchWords("xx\xfeyy", nil)
	require.False(t, ok)
	ok, _ = compile(t, "4b4a").MatchWords("xxkjyy", nil) // "KJ"
	require.True(t, ok)
}
