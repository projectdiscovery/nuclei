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
	// Place a match within max-size, followed by >128KB of data and a corrupted
	// gzip trailer past max-size. A full-stream io.Copy into a temp file fails on
	// the corrupted trailer (and on os.CreateTemp with an invalid temp dir),
	// whereas streaming directly with io.LimitReader stops at max-size and
	// reports the match.
	payload := append([]byte("MATCH_BEFORE_LIMIT\n"), bytes.Repeat([]byte("a"), 128*1024)...)
	payload = append(payload, []byte("\nBEYOND_LIMIT_MARKER\n")...)
	gzBytes := gzipFile(t, payload)
	require.Greater(t, len(gzBytes), 8)
	// Corrupt the trailing CRC32/ISIZE footer so reading past max-size to EOF fails.
	gzBytes[len(gzBytes)-1] ^= 0xff

	dir := t.TempDir()
	gzPath := filepath.Join(dir, "sample.txt.gz")
	require.NoError(t, os.WriteFile(gzPath, gzBytes, 0o600))

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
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
				Name:  "before-limit",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"MATCH_BEFORE_LIMIT"},
			}, {
				Name:  "beyond-limit",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"BEYOND_LIMIT_MARKER"},
			}},
		},
	}
	require.NoError(t, req.Compile(executerOpts))

	// Point temp dir env vars at a nonexistent path so any os.CreateTemp call fails.
	missingTmp := filepath.Join(dir, "nonexistent-tmp-dir")
	t.Setenv("TMPDIR", missingTmp)
	t.Setenv("TMP", missingTmp)
	t.Setenv("TEMP", missingTmp)

	var matchedBefore, matchedBeyond bool
	err := req.ExecuteWithResults(contextargs.NewWithInput(t.Context(), gzPath), nil, nil, func(event *output.InternalWrappedEvent) {
		if event == nil || event.OperatorsResult == nil {
			return
		}
		if _, ok := event.OperatorsResult.Matches["before-limit"]; ok {
			matchedBefore = true
		}
		if _, ok := event.OperatorsResult.Matches["beyond-limit"]; ok {
			matchedBeyond = true
		}
	})
	require.NoError(t, err)
	require.True(t, matchedBefore, "decompressor must stream directly within max-size without creating temp files or draining past max-size")
	require.False(t, matchedBeyond, "content past max-size must not be read or matched")
}
