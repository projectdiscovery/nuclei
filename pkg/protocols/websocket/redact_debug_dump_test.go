package websocket

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	gwriter "github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// logDumps captures what the debug stream prints.
type logDumps struct{ text strings.Builder }

func (l *logDumps) Write(data []byte, _ levels.Level) { _, _ = l.text.Write(data) }

// TestDumpedWebsocketResponseMasksCredentials covers the frame a scan prints
// with -debug. The dump takes the frame as an argument, so no websocket peer is
// needed to drive it.
func TestDumpedWebsocketResponseMasksCredentials(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.Debug = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	printed := &logDumps{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	gologger.DefaultLogger.SetWriter(printed)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(gwriter.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-websocket"})
	request := &Request{options: executerOpts}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	frame := "Authorization: Bearer S3CRET-TOKEN-VALUE"
	dumpResponse(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{}}, request, frame, "ws://example.com/")

	require.Contains(t, printed.text.String(), "Dumped Websocket response", "the frame was not dumped")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed dump carries the credential")
	require.Contains(t, printed.text.String(), "***")
}
