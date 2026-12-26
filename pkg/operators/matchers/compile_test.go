package matchers

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestCompileMatchersRequiresValues(t *testing.T) {
	tests := []struct {
		typ    string
		field  string
		values string
	}{
		{"word", "words", `["hello"]`},
		{"regex", "regex", `["hello"]`},
		{"binary", "binary", `["00"]`},
		{"status", "status", `[200]`},
		{"size", "size", `[0]`},
		{"dsl", "dsl", `["true"]`},
		{"xpath", "xpath", `["//a"]`},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			for _, suffix := range []struct{ name, yaml string }{
				{"omitted", ""},
				{"null", tt.field + ": null\n"},
				{"empty", tt.field + ": []\n"},
			} {
				t.Run(suffix.name, func(t *testing.T) {
					var operator Matcher
					require.NoError(t, yaml.Unmarshal([]byte("type: "+tt.typ+"\n"+suffix.yaml), &operator))
					require.ErrorContains(t, operator.CompileMatchers(), fmt.Sprintf("%s matcher requires at least one %s value", tt.typ, tt.field))
				})
			}
			t.Run("valid", func(t *testing.T) {
				var operator Matcher
				require.NoError(t, yaml.Unmarshal([]byte("type: "+tt.typ+"\n"+tt.field+": "+tt.values), &operator))
				require.NoError(t, operator.CompileMatchers())
			})
		})
	}
}

func TestCompileMatchersAllowsEmptyStringValue(t *testing.T) {
	m := &Matcher{
		Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
		Words: []string{""},
	}
	require.NoError(t, m.CompileMatchers())
	matched, _ := m.MatchWords("body", nil)
	require.True(t, matched)
}

func TestCompileMatchersDSLTrailingBackslash(t *testing.T) {
	// Regression test: a DSL expression whose string literal ends in a
	// backslash used to panic the govaluate lexer (index out of range)
	// while a template was loading. It must surface as a compile error.
	var operator Matcher
	require.NoError(t, yaml.Unmarshal([]byte("type: dsl\ndsl:\n  - \"body == 'x\\\\'\"\n"), &operator))
	require.ErrorContains(t, operator.CompileMatchers(), "Unclosed string literal")
}

func TestCompileMatchersIdempotent(t *testing.T) {
	// Regex, binary, and DSL compiled slices must not double on a second compile.
	offset := 2
	rm := &Matcher{
		Type:   MatcherTypeHolder{MatcherType: RegexMatcher},
		Regex:  []string{"^abc$", "def"},
		Offset: &offset,
	}
	require.NoError(t, rm.CompileMatchers())
	require.NoError(t, rm.CompileMatchers())
	require.Len(t, rm.regexCompiled, 2)
	require.Len(t, rm.offsetRegexCompiled, 2)

	bm := &Matcher{
		Type:   MatcherTypeHolder{MatcherType: BinaryMatcher},
		Binary: []string{"4142", "4344"},
	}
	require.NoError(t, bm.CompileMatchers())
	require.NoError(t, bm.CompileMatchers())
	require.Equal(t, []string{"AB", "CD"}, bm.binaryDecoded)

	dm := &Matcher{
		Type: MatcherTypeHolder{MatcherType: DSLMatcher},
		DSL:  []string{"true", "1 == 1"},
	}
	require.NoError(t, dm.CompileMatchers())
	require.NoError(t, dm.CompileMatchers())
	require.Len(t, dm.dslCompiled, 2)

	// Hex words decoded on the first compile must not be hex-decoded a second time.
	hm := &Matcher{
		Type:     MatcherTypeHolder{MatcherType: WordsMatcher},
		Words:    []string{"4142", "xfiles"},
		Encoding: "hex",
	}
	require.NoError(t, hm.CompileMatchers())
	require.Equal(t, []string{"AB", "xfiles"}, hm.Words)
	require.Equal(t, []bool{true, false}, hm.hexWords)
	require.NoError(t, hm.CompileMatchers())
	require.Equal(t, []string{"AB", "xfiles"}, hm.Words)
	require.Equal(t, []bool{true, false}, hm.hexWords)

	// Case-insensitive hex words also remain idempotent across recompiles.
	hcm := &Matcher{
		Type:            MatcherTypeHolder{MatcherType: WordsMatcher},
		Words:           []string{"4142"},
		Encoding:        "hex",
		CaseInsensitive: true,
	}
	require.NoError(t, hcm.CompileMatchers())
	require.Equal(t, []string{"ab"}, hcm.Words)
	require.NoError(t, hcm.CompileMatchers())
	require.Equal(t, []string{"ab"}, hcm.Words)
	require.Equal(t, []bool{true}, hcm.hexWords)
}
