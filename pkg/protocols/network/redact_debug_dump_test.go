package network

import (
	"encoding/hex"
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

// TestDumpedNetworkResponseMasksCredentials covers a network response the scan
// prints with -debug and stores with -svd: a token the server echoes back is a
// credential, and both copies are masked the way the same header is masked in a
// result.
func TestDumpedNetworkResponseMasksCredentials(t *testing.T) {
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
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-network"})
	executerOpts.Output = store
	request := &Request{options: executerOpts}
	request.debugRedactor = output.NewRedactor(options.Redact, options.NoRedact)

	response := "HTTP/1.1 200 OK\r\nSet-Cookie: session=S3CRET-TOKEN-VALUE\r\n\r\nok"
	dumpResponse(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{}}, request, response, "example.com:80", "example.com")

	require.Len(t, store.entries, 1, "the response was not stored")
	// hex.Dump splits the token across rows, so "does not contain the token" would
	// pass even on the unredacted response; compare with the expected masked dump
	masked := request.debugRedactor.Redact(response)
	require.Contains(t, store.entries[0], hex.Dump([]byte(masked)), "the stored dump is not the masked response")
	// the printed copy is asserted against the same masked dump, so a build that
	// masks only what it stores cannot pass
	// gologger trims the trailing newline of a message, so the printed dump is
	// the masked one without its final line break
	require.Contains(t, printed.text.String(), strings.TrimSpace(hex.Dump([]byte(masked))), "the printed dump is not the masked response")
	require.NotContains(t, printed.text.String(), "S3CRET-TOKEN-VALUE", "the printed dump carries the credential")
}
