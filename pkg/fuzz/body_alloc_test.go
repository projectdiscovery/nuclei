package fuzz

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/retryablehttp-go"
)

// bigBodyRule builds a body rule with two payloads in single mode.
func bigBodyRule(tb testing.TB) *Rule {
	tb.Helper()
	templateVars := variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	rule := &Rule{
		Part: "body",
		Type: "replace",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{"FUZZ1", "FUZZ2"}},
	}
	require.NoError(tb, rule.Compile(nil, &protocols.ExecutorOptions{
		Variables: templateVars,
		Constants: map[string]interface{}{},
		Options:   &types.Options{},
	}))
	return rule
}

// TestFuzzRuleBigBodyAllocatesLittle pins the per-payload cost of fuzzing a
// large body. The body of a built request is already in memory, so reading it
// and copying it again per parse, and copying a megabyte string to report that
// it is not a number, are work the rule does not need. Before the change this
// run allocated about 17.5 MB for two generated requests of a 1 MiB body
// (about eight copies of the body); the bound below is what it allocates after.
func TestFuzzRuleBigBodyAllocatesLittle(t *testing.T) {
	const bodySize = 1 << 20
	rule := bigBodyRule(t)
	req, err := retryablehttp.NewRequest("POST", "http://127.0.0.1/echo", nil)
	require.NoError(t, err)
	httpbody.SetString(req, strings.Repeat("a", bodySize))
	req.Header.Set("Content-Type", "text/plain")

	result := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			generated := 0
			err := rule.Execute(&ExecuteRuleInput{
				Input:       contextargs.NewWithInput(context.Background(), "http://127.0.0.1/echo"),
				BaseRequest: req,
				Values:      map[string]interface{}{},
				Callback: func(GeneratedRequest) bool {
					generated++
					return true
				},
			})
			require.NoError(b, err)
			if generated != 2 {
				b.Fatalf("expected 2 generated requests for 2 payloads, got %d", generated)
			}
		}
	})

	perOp := result.AllocedBytesPerOp()
	t.Logf("%d B/op and %d allocs/op for two generated requests of a %d byte body", perOp, result.AllocsPerOp(), bodySize)
	const bound = 14 << 20
	if perOp > bound {
		t.Fatalf("fuzzing a %d byte body allocated %d bytes for two generated requests, more than the %d bound", bodySize, perOp, bound)
	}
}
