package matchers

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func fileMatcherEvalContext(t *testing.T) *dsl.EvalContext {
	t.Helper()

	templateDir := t.TempDir()
	templatePath := filepath.Join(templateDir, "template.yaml")
	require.NoError(t, os.WriteFile(filepath.Join(templateDir, "payload.txt"), []byte("expected-body"), 0o600))

	options := &types.Options{
		LoadHelperFileFunction: func(helperFile, tplPath string, _ catalog.Catalog) (io.ReadCloser, error) {
			if tplPath != templatePath {
				return nil, fmt.Errorf("unexpected template path %q", tplPath)
			}
			return os.Open(filepath.Join(filepath.Dir(tplPath), helperFile))
		},
	}

	return &dsl.EvalContext{
		Options: options,
		Files: &dsl.FileLoadContext{
			Options:      options,
			TemplatePath: templatePath,
		},
	}
}

func TestMatchDSLFileHelperOnSeparateGoroutine(t *testing.T) {
	ctx := fileMatcherEvalContext(t)

	m := &Matcher{Type: MatcherTypeHolder{MatcherType: DSLMatcher}, DSL: []string{`body == file("payload.txt")`}}
	require.NoError(t, m.CompileMatchers())

	data := map[string]interface{}{"body": "expected-body"}
	matched := make(chan bool, 1)
	go func() {
		matched <- m.MatchDSLWithOptions(data, ctx)
	}()

	require.True(t, <-matched, "file() must resolve from the explicit context on any goroutine")
}

func TestMatchDSLFileHelperWithoutContextFailsClosed(t *testing.T) {
	m := &Matcher{Type: MatcherTypeHolder{MatcherType: DSLMatcher}, DSL: []string{`body == file("payload.txt")`}}
	require.NoError(t, m.CompileMatchers())

	data := map[string]interface{}{"body": "expected-body"}
	require.False(t, m.MatchDSL(data), "file() without a template sandbox must not match")
	require.False(t, m.MatchDSLWithOptions(data, &dsl.EvalContext{Options: &types.Options{}}),
		"file() without a file load context must not match")
}
