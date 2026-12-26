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
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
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

func TestFlowWhoisRequestEvaluatesTemplateVariables(t *testing.T) {
	modes := []struct {
		name  string
		multi bool
		flow  string
	}{
		{name: "flow", flow: "whois();"},
		{name: "multiproto", multi: true},
	}
	tests := []struct {
		name      string
		value     string
		extracted string
		wantQuery string
	}{
		{name: "request value", value: "{{Host}}", wantQuery: "example.com"},
		{name: "extracted value", value: "{{extracted}}", extracted: "alpha.com", wantQuery: "alpha.com"},
	}
	for _, mode := range modes {
		for _, tt := range tests {
			t.Run(mode.name+"/"+tt.name, func(t *testing.T) {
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

				executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-flow-template-vars"})
				executerOpts.IsMultiProtocol = mode.multi
				executerOpts.Flow = mode.flow
				templateVars := variables.Variable{
					LazyEval:                  true,
					InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
				}
				templateVars.Set("addr", tt.value)
				executerOpts.Variables = templateVars

				request := &Request{
					ID:     "whois-flow-template-vars",
					Query:  "{{addr}}",
					Server: "http://127.0.0.1:0",
				}
				require.NoError(t, request.Compile(executerOpts))

				target := contextargs.NewWithInput(context.Background(), "example.com")
				ctx := executerOpts.GetTemplateCtx(target.MetaInput)
				if tt.extracted != "" {
					ctx.Set("extracted", tt.extracted)
				}
				stale := map[string]interface{}{"addr": tt.value}
				ctx.Merge(stale)
				ctx.MergeTemplateVariables(stale)
				metadata := output.InternalEvent(ctx.GetAll())

				_ = request.ExecuteWithResults(target, metadata, nil, func(*output.InternalWrappedEvent) {})
				got := logs.String()
				require.Contains(t, got, "client: Request query : "+tt.wantQuery)
				require.NotContains(t, got, "{{")
			})
		}
	}
}
