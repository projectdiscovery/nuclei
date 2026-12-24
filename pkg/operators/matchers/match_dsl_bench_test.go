package matchers

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func benchmarkMatcher(b *testing.B, source string) *Matcher {
	b.Helper()

	matcher := &Matcher{Type: MatcherTypeHolder{MatcherType: DSLMatcher}, DSL: []string{source}}
	if err := matcher.CompileMatchers(); err != nil {
		b.Fatalf("compile %q: %v", source, err)
	}

	return matcher
}

func BenchmarkMatchDSLWithOptions(b *testing.B) {
	data := map[string]interface{}{
		"status_code": 200,
		"body":        "abc" + strings.Repeat("x", 512),
		"token":       "abc",
	}
	ctx := &dsl.EvalContext{Options: &types.Options{RestrictLocalNetworkAccess: true}}

	for _, source := range []string{
		"status_code == 200",
		"contains(body, 'x')",
		"contains(body, '{{token}}')",
	} {
		matcher := benchmarkMatcher(b, source)

		b.Run(source, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if !matcher.MatchDSLWithOptions(data, ctx) {
					b.Fatal("expected a match")
				}
			}
		})
	}
}
