package whois

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	gwriter "github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

type whoisLogWriter struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (w *whoisLogWriter) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	w.buf.Write(data)
	w.mu.Unlock()
}

func (w *whoisLogWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// A flow request queries the first value of a multi-value extract instead of
// the whole list kept in the template context.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestFlowWhoisRequestRendersFirstValueOfMultiValueExtract(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.Verbose = true
	options.Timeout = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	logs := &whoisLogWriter{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	gologger.DefaultLogger.SetWriter(logs)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(gwriter.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-flow-multi-value"})
	executerOpts.Flow = "whois();"

	request := &Request{
		ID:     "whois-flow-multi-value",
		Query:  "{{token}}",
		Server: "http://127.0.0.1:0",
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "example.com")
	executerOpts.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha.com", "beta.com"})

	_ = request.ExecuteWithResults(target, output.InternalEvent{"token": "alpha.com"}, nil, func(*output.InternalWrappedEvent) {})
	got := logs.String()
	require.Contains(t, got, "client: Request query : alpha.com")
	require.NotContains(t, got, "beta.com")
}
