package headless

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

// storedDumps records what -svd would write.
type storedDumps struct {
	output.Writer
	entries []string
}

func (s *storedDumps) WriteStoreDebugData(host, templateID, eventType string, data string) {
	s.entries = append(s.entries, data)
}

// logDumps captures what the debug stream prints.
type logDumps struct{ text strings.Builder }

func (l *logDumps) Write(data []byte, _ levels.Level) { _, _ = l.text.Write(data) }

// TestDumpedHeadlessResponseMasksCredentials covers the page a scan prints with
// -debug and stores with -svd: a page can echo a token the template sent it, and
// both copies are masked. The dump takes the page as an argument, so no browser
// is needed to drive it.
func TestDumpedHeadlessResponseMasksCredentials(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.Debug = true
	options.StoreResponse = true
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
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-headless"})
	executerOpts.Output = store
	redactor := output.NewRedactor(options.Redact, options.NoRedact)

	body := `<html><body>Authorization: Bearer S3CRET-TOKEN-VALUE</body></html>`
	dumpResponse(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{}}, executerOpts, redactor, body, "http://example.com/")

	require.Len(t, store.entries, 1, "the page was not stored")
	require.NotContains(t, store.entries[0], "S3CRET-TOKEN-VALUE", "the stored dump carries the credential")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed dump carries the credential")
	require.Contains(t, printed.text.String(), "***")
}
