package offlinehttp

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	gwriter "github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

type logDumps struct{ text strings.Builder }

func (l *logDumps) Write(data []byte, _ levels.Level) { _, _ = l.text.Write(data) }

// TestDumpedSavedResponseMasksCredentials covers a saved response a scan prints
// with -debug while replaying it. The dump takes the saved bytes as an argument,
// so no corpus is needed to drive it.
func TestDumpedSavedResponseMasksCredentials(t *testing.T) {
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

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-offlinehttp"})
	request := &Request{options: executerOpts}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	saved := "HTTP/1.1 200 OK\r\nSet-Cookie: session=S3CRET-TOKEN-VALUE\r\n\r\nok"
	dumpSavedResponse(request, saved)

	require.Contains(t, printed.text.String(), "Dumped offline-http request", "the saved response was not dumped")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed dump carries the credential")
	require.Contains(t, printed.text.String(), "***")
}
