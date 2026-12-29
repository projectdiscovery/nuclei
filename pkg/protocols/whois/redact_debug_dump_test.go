package whois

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

type logDumps struct{ text strings.Builder }

func (l *logDumps) Write(data []byte, _ levels.Level) { _, _ = l.text.Write(data) }

// TestDumpedWhoisResponseMasksCredentials covers the registry answer a scan
// prints with -debug. The dump takes the answer as an argument, so no registry
// endpoint is needed to drive it.
func TestDumpedWhoisResponseMasksCredentials(t *testing.T) {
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

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-whois"})
	request := &Request{options: executerOpts}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	response := `{"domain":"example.com","echo":"Authorization: Bearer S3CRET-TOKEN-VALUE"}`
	dumpResponse(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{}}, request, response, "example.com")

	require.Contains(t, printed.text.String(), "Dumped WHOIS response", "the answer was not dumped")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed dump carries the credential")
	require.Contains(t, printed.text.String(), "***")
}
