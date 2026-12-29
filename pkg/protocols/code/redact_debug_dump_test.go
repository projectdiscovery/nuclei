package code

import (
	"bytes"
	"context"
	"strings"
	"testing"

	gozerotypes "github.com/projectdiscovery/gozero/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"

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

// TestDumpedCodeExecutionMasksCredentials covers what a script wrote: the scan
// prints it with -debug and stores it with -svd, and a script that echoes a
// token it was handed would otherwise put that token in both.
func TestDumpedCodeExecutionMasksCredentials(t *testing.T) {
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
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-code"})
	executerOpts.Output = store
	request := &Request{options: executerOpts}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	dumpExecution(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{}}, request,
		"Authorization: Bearer S3CRET-TOKEN-VALUE", "localhost", "")

	require.Len(t, store.entries, 1, "the output was not stored")
	require.NotContains(t, store.entries[0], "S3CRET-TOKEN-VALUE", "the stored dump carries the credential")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed dump carries the credential")
	require.Contains(t, printed.text.String(), "***")
}

// The message -debug prints for an executed code request carries the source,
// the command and the output, and any of the three can hold the credential the
// script was handed. Each one is checked, because masking only the dump that
// -svd writes left the token in the debug log a few lines earlier.
func TestDebugDumpedExecutionMasksEverySection(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.Debug = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-code-debug"})
	request := &Request{options: executerOpts, Source: `echo "Authorization: Bearer S3CRET-TOKEN-VALUE"`}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	gOutput := &gozerotypes.Result{Command: "curl -H 'Authorization: Bearer S3CRET-TOKEN-VALUE' http://example.com"}
	gOutput.DebugData = bytes.NewBufferString("response echoed Authorization: Bearer S3CRET-TOKEN-VALUE")

	input := contextargs.NewWithInput(context.Background(), "example.com")
	message := dumpedExecutionMessage(request, input, map[string]interface{}{}, gOutput)

	require.Contains(t, message, "Source Code:", "the message still names its sections")
	require.Contains(t, message, "Command Executed:")
	require.Contains(t, message, "Command Output:")
	require.Contains(t, message, "***", "the redactor replaced the credential")
	require.NotContains(t, message, "S3CRET-TOKEN-VALUE", "a credential in the source, the command or the output reached the debug log")
}
