package dsl

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func BenchmarkEvalWithOptions(b *testing.B) {
	options := &types.Options{RestrictLocalNetworkAccess: true}
	values := map[string]interface{}{"status_code": 200, "body": strings.Repeat("x", 512)}

	for _, source := range []string{
		"status_code == 200",
		"contains(body, 'x')",
		"resolve('example.com')",
	} {
		compiled, err := govaluate.NewEvaluableExpressionWithFunctions(source, HelperFunctions)
		if err != nil {
			b.Fatalf("compile %q: %v", source, err)
		}

		b.Run(source, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, _ = EvalWithOptions(compiled, values, options)
			}
		})
	}
}
