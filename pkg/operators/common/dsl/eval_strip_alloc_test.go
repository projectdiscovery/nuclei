//go:build !race

package dsl

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestEvalWithContextStripsLongSourceOnce covers a source too long to cache:
// the network and file helper checks share one strip of the source instead of
// each copying and scanning the whole text.
func TestEvalWithContextStripsLongSourceOnce(t *testing.T) {
	const size = 2048
	source := "contains(body, '" + strings.Repeat("x", size) + "')"
	compiled := compileForTest(t, source)
	values := map[string]interface{}{"body": strings.Repeat("x", size)}
	ctx := &EvalContext{Options: &types.Options{}, Files: &FileLoadContext{}}

	perStrip := testing.AllocsPerRun(50, func() {
		_ = stripQuotedStrings(source)
	})
	direct := testing.AllocsPerRun(50, func() {
		_, _ = compiled.Evaluate(values)
	})
	evaluated := testing.AllocsPerRun(50, func() {
		_, _ = EvalWithContext(compiled, values, ctx)
	})
	require.Equal(t, direct+perStrip, evaluated, "a long uncached source is stripped once, not once per helper check")
}
