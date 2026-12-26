package operators

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/stretchr/testify/require"
)

// A template that carries an empty regex or binary pattern is rejected while its
// operators compile, instead of matching every response it runs against. An
// empty word is deliberately still accepted: published templates use it as an
// always-true matcher.
func TestCompileRejectsEmptyPatternInTemplate(t *testing.T) {
	for _, test := range []struct {
		name    string
		matcher *matchers.Matcher
		wantErr string
	}{
		{
			name: "regex",
			matcher: &matchers.Matcher{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.RegexMatcher},
				Regex: []string{""},
			},
			wantErr: "regex matcher value 1 is empty",
		},
		{
			name: "binary",
			matcher: &matchers.Matcher{
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.BinaryMatcher},
				Binary: []string{""},
			},
			wantErr: "binary matcher value 1 is empty",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ops := &Operators{Matchers: []*matchers.Matcher{test.matcher}}
			require.ErrorContains(t, ops.Compile(), test.wantErr)
		})
	}

	t.Run("an empty word still compiles", func(t *testing.T) {
		ops := &Operators{Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{""},
		}}}
		require.NoError(t, ops.Compile())
	})
}
