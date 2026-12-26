package llm

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// TruncateApproxTokens keeps the prompt inside the model's context window, so it
// cuts at a byte budget of four bytes per token. A cut that lands inside a
// multi-byte character leaves the prompt with a partial rune at the end, which is
// not the text the response carried: the provider either rejects the request or
// shows the model a replacement character.
func TestTruncateApproxTokensKeepsWholeRunes(t *testing.T) {
	tests := []struct {
		name  string
		input string
		token int
		want  string
	}{
		{"cut inside a two byte rune", "aéé", 1, "aé"},
		{"cut inside a later rune", "aaaéé", 1, "aaa"},
		{"cut on a rune boundary", "ééé", 1, "éé"},
		{"ascii is unaffected", "abcdefgh", 1, "abcd"},
		{"no truncation when the budget covers the input", "abc", 1, "abc"},
		{"exact multiple of four bytes", "abcdabcd", 2, "abcdabcd"},
		{"four byte runes", "a\U0001F600\U0001F600", 1, "a"},
		{"no budget returns the input", "aéé", 0, "aéé"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := TruncateApproxTokens(test.input, test.token)
			require.Equal(t, test.want, got)
			require.True(t, utf8.ValidString(got), "truncated prompt is not valid UTF-8: %q", got)
			require.LessOrEqual(t, len(got), len(test.input))
		})
	}
}

// Every prefix of a mixed ASCII and multi-byte input has to stay valid, whatever
// budget is asked for.
func TestTruncateApproxTokensStaysValidForEveryBudget(t *testing.T) {
	input := strings.Repeat("aé", 40) + "done"

	for token := 0; token <= len(input)/4+2; token++ {
		got := TruncateApproxTokens(input, token)
		require.True(t, utf8.ValidString(got), "budget %d produced invalid UTF-8: %q", token, got)
		require.True(t, strings.HasPrefix(input, got), "budget %d returned text that is not a prefix: %q", token, got)
	}
}

// A body that is not UTF-8 at all has no rune boundary to back up to. The walk
// is bounded, so the prompt keeps most of the budget instead of emptying and
// sending the model nothing to judge.
func TestTruncateApproxTokensKeepsABinaryBody(t *testing.T) {
	input := "a" + strings.Repeat("\x80", 100)

	got := TruncateApproxTokens(input, 25)

	require.Equal(t, "a"+strings.Repeat("\x80", 96), got)
}
