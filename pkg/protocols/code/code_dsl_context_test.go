package code

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// a helper that reads a file is denied without the scan's evaluation context, so
// an expression that uses one says nothing about the event and must not be read
// as a mismatch for a stopped run
func TestDSLExpressionBindsTheScansHelpers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "needle.txt"), []byte("dns"), 0o600))
	templatePath := filepath.Join(dir, "template.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: test\n"), 0o600))

	matcher := &matchers.Matcher{
		Type:      matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
		DSL:       []string{`interactsh_protocol == "dns" && len(file("needle.txt")) > 0`},
		Condition: "and",
	}
	require.NoError(t, matcher.CompileMatchers())
	data := map[string]interface{}{"interactsh_protocol": "dns"}

	options := &types.Options{AllowLocalFileAccess: true}
	evalCtx := &dsl.EvalContext{
		Options: options,
		Files:   &dsl.FileLoadContext{Options: options, TemplatePath: templatePath},
	}
	result, err := matcher.EvalDSLExpression(0, data, evalCtx)
	require.NoError(t, err)
	require.True(t, result.Readable, "an expression whose helper reads a file the scan allows was dropped as unreadable")
	require.True(t, result.Matched)

	// without the context the helper is denied, and the expression is not
	// readable: that is what the stopped-run path has to skip rather than count
	// as a mismatch
	_, err = matcher.EvalDSLExpression(0, data, nil)
	require.Error(t, err, "the fixture does not exercise the context: the helper resolves without one")
}
