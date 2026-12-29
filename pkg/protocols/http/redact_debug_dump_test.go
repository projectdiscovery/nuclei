package http

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	gwriter "github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// storedDumps records what -svd would write, so the file path is asserted
// separately from the printed stream.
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

// TestDumpedResponseMasksCredentials covers a response the scan prints with
// -debug and writes with -svd: a Set-Cookie the server sends is a credential,
// and both copies are masked the way the same header is masked in a result.
func TestDumpedResponseMasksCredentials(t *testing.T) {
	for _, tc := range []struct {
		name     string
		noRedact bool
		masked   bool
	}{
		{name: "redacted by default", masked: true},
		{name: "left alone with -no-redact", noRedact: true, masked: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			options.Debug = true
			options.StoreResponse = true
			options.NoRedact = tc.noRedact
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
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redact-dump"})
			executerOpts.Output = store

			request := &Request{ID: "redact-dump", Path: []string{"{{BaseURL}}/"}}
			require.NoError(t, request.Compile(executerOpts))

			response := "HTTP/1.1 200 OK\r\nSet-Cookie: session=S3CRET-SET\r\nContent-Type: text/plain\r\n\r\nok"
			dumpResponse(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{}}, request, response,
				"http://example.com/", "text/plain", false, "http://example.com/")

			require.Len(t, store.entries, 1, "the response was not stored")
			if tc.masked {
				require.NotContains(t, store.entries[0], "S3CRET-SET", "the stored dump carries the cookie")
				require.Contains(t, store.entries[0], "***")
				require.NotContains(t, printed.text.String(), "S3CRET-SET", "the printed dump carries the cookie")
				require.Contains(t, printed.text.String(), "***")
				return
			}
			require.Contains(t, store.entries[0], "S3CRET-SET", "-no-redact must leave the stored dump as it was")
			require.Contains(t, printed.text.String(), "S3CRET-SET", "-no-redact must leave the printed dump as it was")
		})
	}
}
