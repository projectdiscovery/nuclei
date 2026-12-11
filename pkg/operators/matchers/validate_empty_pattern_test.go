package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// An empty regex matches at every position and an empty binary pattern is
// contained in every corpus, so a template that carries one is an always-true
// check whose finding is indistinguishable from a real one. Both are rejected
// while the template loads.
//
// An empty word is not rejected: it matches every response the same way, but
// published templates use it on purpose as an always-true matcher, so that stays
// allowed. TestCompileMatchersAllowsEmptyStringValue keeps that contract.
func TestCompileMatchersRejectsEmptyPatternValues(t *testing.T) {
	tests := []struct {
		typ     string
		source  string
		wantErr string
	}{
		{"regex", "type: regex\nregex: [\"\"]\n", "regex matcher value 1 is empty"},
		{"binary", "type: binary\nbinary: [\"\"]\n", "binary matcher value 1 is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			var operator Matcher
			require.NoError(t, yaml.Unmarshal([]byte(tt.source), &operator))

			err := operator.CompileMatchers()
			require.Error(t, err)
			require.ErrorContains(t, err, tt.wantErr)
			require.ErrorContains(t, err, "matches every response")
		})
	}

	t.Run("the message names the position", func(t *testing.T) {
		var operator Matcher
		require.NoError(t, yaml.Unmarshal([]byte("type: regex\nregex: [\"^admin$\", \"\"]\n"), &operator))
		require.ErrorContains(t, operator.CompileMatchers(), "regex matcher value 2 is empty")
	})

	t.Run("an empty word stays allowed", func(t *testing.T) {
		// Published templates use an empty word as an always-true matcher, so this
		// must keep compiling even though it matches every response.
		var operator Matcher
		require.NoError(t, yaml.Unmarshal([]byte("type: word\nwords: [\"\"]\n"), &operator))
		require.NoError(t, operator.CompileMatchers())
	})

	t.Run("non-empty patterns still compile", func(t *testing.T) {
		for _, source := range []string{
			"type: word\nwords: [\"admin\"]\n",
			"type: regex\nregex: [\"^admin$\"]\n",
			"type: binary\nbinary: [\"00\"]\n",
			"type: word\nencoding: hex\nwords: [\"00ff\"]\n",
		} {
			var operator Matcher
			require.NoError(t, yaml.Unmarshal([]byte(source), &operator))
			require.NoError(t, operator.CompileMatchers(), source)
		}
	})
}
