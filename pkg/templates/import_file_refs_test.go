package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/code"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// A relative file reference in a template names the file next to the
// template, not a file in the working directory the scan happens to run
// from.
func TestImportFileRefsResolvesNextToTemplate(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helper.sh"), []byte("echo sibling"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helper.js"), []byte("Export('sibling')"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "flow.js"), []byte("http(1)"), 0o600))

	template := &Template{
		RequestsCode:       []*code.Request{{Source: "helper.sh"}},
		RequestsJavascript: []*javascript.Request{{Code: "helper.js"}},
		Flow:               "flow.js",
	}
	options := &protocols.ExecutorOptions{
		TemplatePath: filepath.Join(dir, "template.yaml"),
		Options:      &types.Options{AllowLocalFileAccess: true},
	}
	require.NoError(t, template.ImportFileRefs(options))
	require.Equal(t, "echo sibling", template.RequestsCode[0].Source)
	require.Equal(t, "Export('sibling')", template.RequestsJavascript[0].Code)
	require.Equal(t, "http(1)", template.Flow)
	require.Len(t, template.ImportedFiles, 3)
}

// A reference that names no file next to the template and none in the
// working directory stays as written: it is a snippet, not an import.
func TestImportFileRefsLeavesSnippetAlone(t *testing.T) {
	template := &Template{
		RequestsCode: []*code.Request{{Source: "echo hello"}},
	}
	options := &protocols.ExecutorOptions{
		TemplatePath: filepath.Join(t.TempDir(), "template.yaml"),
		Options:      &types.Options{AllowLocalFileAccess: true},
	}
	require.NoError(t, template.ImportFileRefs(options))
	require.Equal(t, "echo hello", template.RequestsCode[0].Source)
	require.Empty(t, template.ImportedFiles)
}
