package file

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

func TestDecompressorEnforcesMaxSizeWithoutTempFile(t *testing.T) {
	// Place a marker beyond the configured max-size inside a gzip stream.
	payload := append(bytes.Repeat([]byte("a"), 128*1024), []byte("\nBEYOND_LIMIT_MARKER\n")...)
	gzBytes := gzipFile(t, payload)

	dir := t.TempDir()
	gzPath := filepath.Join(dir, "sample.txt.gz")
	require.NoError(t, os.WriteFile(gzPath, gzBytes, 0o600))

	options := testutils.DefaultOptions
	testutils.Init(options)
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "test-decompressor-limit",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})

	req := &Request{
		ID:          "test-decompressor-limit",
		MaxSize:     "64kb",
		NoRecursive: true,
		Extensions:  []string{"all"},
		Archive:     true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"BEYOND_LIMIT_MARKER"},
			}},
		},
	}
	require.NoError(t, req.Compile(executerOpts))

	// Use an isolated temp dir during execution to verify no temp files are created.
	tmpWatch := t.TempDir()
	t.Setenv("TMPDIR", tmpWatch)
	t.Setenv("TMP", tmpWatch)
	t.Setenv("TEMP", tmpWatch)

	var matched bool
	err := req.ExecuteWithResults(contextargs.NewWithInput(t.Context(), gzPath), nil, nil, func(event *output.InternalWrappedEvent) {
		if event != nil && event.HasOperatorResult() {
			matched = true
		}
	})
	require.NoError(t, err)
	require.False(t, matched, "content past max-size must not be read or matched")

	entries, err := os.ReadDir(tmpWatch)
	require.NoError(t, err)
	require.Empty(t, entries, "decompressor must stream directly without creating temp files")
}
