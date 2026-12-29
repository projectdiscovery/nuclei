package file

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

// TestDumpedFileSnippetMasksCredentials covers the snippet the file protocol
// prints with -debug: a matched line can carry a credential the file holds, and
// the printed copy is masked while the match itself is unaffected.
func TestDumpedFileSnippetMasksCredentials(t *testing.T) {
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

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-file"})
	request := &Request{options: executerOpts}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	// the operators result carries the matched word, so the highlighter decorates
	// the header name before the value: masking after that would miss it
	result := &operators.Result{Matched: true, Matches: map[string][]string{"Authorization": {"Authorization"}}}
	matches := []FileMatch{{Raw: "Authorization: Bearer S3CRET-TOKEN-VALUE", Line: 3, Match: true}}
	dumpResponse(&output.InternalWrappedEvent{OperatorsResult: result}, executerOpts, request.debugRedactor, matches, "/tmp/account.txt")

	require.Contains(t, printed.text.String(), "Dumped match/extract file snippet", "the snippet was not dumped")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed snippet carries the credential")
	require.Contains(t, printed.text.String(), "***")

	// a binary snippet is hex-dumped, and the credential bytes have to be masked
	// before that happens or they stay readable in the hex columns
	printed.text.Reset()
	binary := []FileMatch{{Raw: "Authorization: Bearer S3CRET-TOKEN-VALUE\x00\x01", Line: 4, Match: true}}
	dumpResponse(&output.InternalWrappedEvent{OperatorsResult: result}, executerOpts, request.debugRedactor, binary, "/tmp/binary.bin")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the hex dump carries the credential")
}
