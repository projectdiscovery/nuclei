package javascript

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

type storedDumps struct {
	output.Writer
	entries []string
}

func (s *storedDumps) WriteStoreDebugData(host, templateID, eventType string, data string) {
	s.entries = append(s.entries, data)
}

type logDumps struct{ text strings.Builder }

func (l *logDumps) Write(data []byte, _ levels.Level) { _, _ = l.text.Write(data) }

// TestDumpedScriptResultsMasksCredentials covers what a script returned: the
// scan prints it with -debug and stores it with -svd, and a result can hold a
// token the script was handed. The dump takes the results as an argument, so the
// goja runtime is not needed to drive it.
func TestDumpedScriptResultsMasksCredentials(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.Debug = true
	options.StoreResponse = true
	// token is not one of the default keys, so the user's -redact list carries it
	options.Redact = []string{"token"}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	printed := &logDumps{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	gologger.DefaultLogger.SetWriter(printed)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(gwriter.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	store := &storedDumps{}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-javascript"})
	executerOpts.Output = store
	request := &Request{options: executerOpts}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	dumpScriptResults(request, map[string]interface{}{
		"Authorization": "Bearer S3CRET-TOKEN-VALUE",
		"status":        "ok",
	}, "http://example.com/?token=S3CRET-TOKEN-VALUE")

	require.Len(t, store.entries, 1, "the results were not stored")
	require.NotContains(t, store.entries[0], "S3CRET-TOKEN-VALUE", "the stored dump carries the credential")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed dump carries the credential")
	require.Contains(t, printed.text.String(), "***")
	// the dump is logged with the target as the address metadata, which the CLI
	// formatter prints as key=value after the message, so a target whose query
	// holds a credential has to be masked there too
	require.Contains(t, printed.text.String(), "token=***", "the address line prints the query value unmasked")
}
