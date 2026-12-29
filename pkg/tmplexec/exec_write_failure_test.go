package tmplexec_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// failingSink is an output writer whose every write fails, the way a full disk
// or a closed pipe fails.
type failingSink struct {
	*testutils.MockOutputWriter
}

func (f failingSink) Write(*output.ResultEvent) error {
	return errors.New("no space left on device")
}

// A record the sink refused is a failure of this template on this target, not a
// warning between results: Execute reports it with the execution error, and the
// bool it returns still means the template matched, because the result was
// produced even though it could not be persisted.
//
//nolint:paralleltest // protocolstate is initialized through the global options
func TestExecuteReportsASinkFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "token=abc")
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	progressImpl, err := progress.NewStatsTicker(0, false, false, false, 0)
	require.NoError(t, err)

	executerOpts := &protocols.ExecutorOptions{
		Output:      failingSink{MockOutputWriter: testutils.NewMockOutputWriter(options.OmitTemplate)},
		Options:     options,
		Progress:    progressImpl,
		Catalog:     disk.NewCatalog(config.DefaultConfig.TemplatesDirectory),
		RateLimiter: ratelimit.New(context.Background(), uint(options.RateLimit), time.Second),
		Parser:      templates.NewParser(),
	}
	t.Cleanup(executerOpts.RateLimiter.Stop)

	path := filepath.Join(t.TempDir(), "template.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowMatchingTemplate), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := template.Executer.Execute(scan.NewScanContext(context.Background(), input))

	require.True(t, matched, "the template matched even though the record could not be written")
	require.ErrorContains(t, err, "no space left on device", "the write failure is reported with the execution error")
}
