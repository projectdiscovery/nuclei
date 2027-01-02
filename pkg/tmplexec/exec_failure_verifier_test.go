package tmplexec

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

type failureEngine struct {
	event *output.InternalWrappedEvent
	log   bool
}

func (e *failureEngine) Compile() error { return nil }

func (e *failureEngine) ExecuteWithResults(ctx *scan.ScanContext) error {
	if e.log {
		ctx.LogEvent(e.event)
	}
	return nil
}

func (e *failureEngine) Name() string { return "failure-test" }

type failureCaptureWriter struct {
	output.Writer
	failure *output.InternalWrappedEvent
}

func (w *failureCaptureWriter) WriteFailure(event *output.InternalWrappedEvent) error {
	w.failure = event
	return nil
}

// A verified template's failure event must carry its verifier so the writer
// resolves the template path with the same cache key as its matched results.
func TestFailureEventsCarryTemplateVerifier(t *testing.T) {
	const verifier = keys.PDVerifier
	path := filepath.Join(t.TempDir(), "signed.yaml")
	tests := []struct {
		name string
		log  bool
	}{
		{name: "matcher event", log: true},
		{name: "fallback event", log: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			writer := &failureCaptureWriter{}
			event := &output.InternalWrappedEvent{
				InternalEvent: output.InternalEvent{
					"template-id":   "signed-template",
					"template-path": path,
					"template-info": model.Info{Name: "signed template"},
					"type":          "http",
					"host":          "http://example.com",
					"response":      "HTTP/1.1 200 OK\r\n\r\nbody",
				},
			}
			executer := &TemplateExecuter{
				engine: &failureEngine{event: event, log: test.log},
				options: &protocols.ExecutorOptions{
					TemplateID:       "signed-template",
					TemplatePath:     path,
					TemplateInfo:     model.Info{Name: "signed template"},
					TemplateVerifier: verifier,
					Output:           writer,
					Options:          &types.Options{MatcherStatus: true},
				},
			}

			input := contextargs.NewWithInput(context.Background(), "http://example.com")
			_, err := executer.Execute(scan.NewScanContext(context.Background(), input))
			require.NoError(t, err)
			require.NotNil(t, writer.failure)
			if test.log {
				require.Equal(t, verifier, writer.failure.InternalEvent["template-verifier"])
				return
			}
			require.Len(t, writer.failure.Results, 1)
			require.Equal(t, verifier, writer.failure.Results[0].TemplateVerifier)
		})
	}
}
