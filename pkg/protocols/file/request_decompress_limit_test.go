package file

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestDecompressedStreamIsBoundedByMaxSize covers a compressed input whose contents
// are far larger than max-size. The matches only ever see max-size bytes, so the
// decompressed copy that feeds them has to stop there too: it used to be written out
// in full first, so a small file could fill the temporary directory with gigabytes
// before the limit applied.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestDecompressedStreamIsBoundedByMaxSize(t *testing.T) {
	// The decompressed copy is written to a file in the temporary directory, so
	// point that at a directory the test can watch.
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)

	// 64MB of zeros compresses to a few kilobytes: a small input that expands far
	// past the one megabyte limit below.
	archive := gzipFile(t, make([]byte, 64<<20))
	require.Less(t, len(archive), 1<<20, "the fixture is not the small input it claims to be")

	inputDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inputDir, "bomb.gz"), archive, 0o600))

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "file-bomb",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	request := &Request{
		ID:      "file-bomb",
		MaxSize: "1Mb",
		Archive: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  "raw",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"nothing-matches-this"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	var peak atomic.Int64
	stop := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-stop:
				return
			default:
			}
			entries, err := os.ReadDir(tempDir)
			if err != nil {
				return
			}
			var total int64
			for _, entry := range entries {
				if info, err := entry.Info(); err == nil {
					total += info.Size()
				}
			}
			if total > peak.Load() {
				peak.Store(total)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), inputDir), nil, nil,
		func(*output.InternalWrappedEvent) {})
	close(stop)
	<-watched

	require.NoError(t, err)
	require.Less(t, peak.Load(), int64(8<<20),
		"the decompressed stream was written out in full (%d bytes) before max-size applied", peak.Load())
}
