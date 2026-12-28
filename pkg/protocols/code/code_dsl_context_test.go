package code

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// a helper that reads a file is denied without the scan's evaluation context, so
// an expression that uses one would be dropped as unreadable for a stopped run
// even though the matcher itself binds the same helpers through that context
func TestDSLEvaluatesBindsTheScansHelpers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "needle.txt"), []byte("dns"), 0o600))
	templatePath := filepath.Join(dir, "template.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: test\n"), 0o600))

	expression := `interactsh_protocol == "dns" && len(file("needle.txt")) > 0`
	data := map[string]interface{}{"interactsh_protocol": "dns"}

	options := &types.Options{AllowLocalFileAccess: true}
	evalCtx := &dsl.EvalContext{
		Options: options,
		Files:   &dsl.FileLoadContext{Options: options, TemplatePath: templatePath},
	}
	require.True(t, dslEvaluates(data, expression, evalCtx), "an expression whose helper reads a file the scan allows was dropped as unreadable")

	// the same expression without the context is the regression this guards:
	// the helper is denied and the whole expression stops counting as readable
	require.False(t, dslEvaluates(data, expression, nil), "the fixture does not exercise the context: the helper resolves without one")
}
