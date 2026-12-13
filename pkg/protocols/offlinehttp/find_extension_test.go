package offlinehttp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// savedResponsePair is a saved response, the shape a burp or devtools dump has.
const savedResponsePair = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nhello world"

func runOfflineHTTPInput(t *testing.T, target string) []*output.InternalWrappedEvent {
	t.Helper()

	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-input",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	ops := &operators.Operators{Matchers: []*matchers.Matcher{{
		Part:  "body",
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"hello world"},
	}}}
	require.NoError(t, ops.Compile())
	executerOpts.Operators = []*operators.Operators{ops}
	require.NoError(t, request.Compile(executerOpts))

	var events []*output.InternalWrappedEvent
	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), target), nil, nil, func(event *output.InternalWrappedEvent) {
		events = append(events, event)
	}))
	return events
}

// TestOfflineHTTPExplicitFileAnyExtension covers -file on one named file: a
// saved response is often pair.http, pair.raw or has no extension, and the file
// the user named is the input whether or not it ends in .txt.
func TestOfflineHTTPExplicitFileAnyExtension(t *testing.T) {
	for _, name := range []string{"pair.http", "pair.raw", "pair"} {
		path := filepath.Join(t.TempDir(), name)
		require.NoError(t, os.WriteFile(path, []byte(savedResponsePair), 0o600))

		require.NotEmpty(t, runOfflineHTTPInput(t, path), "an explicitly named %s file produced no event", name)
	}
}

// TestOfflineHTTPDirectoryKeepsTextFilter is the control: a directory walk still
// picks up the .txt files only.
func TestOfflineHTTPDirectoryKeepsTextFilter(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pair.txt"), []byte(savedResponsePair), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pair.http"), []byte(savedResponsePair), 0o600))

	require.Len(t, runOfflineHTTPInput(t, dir), 1, "the directory walk picked up a file that is not .txt")
}
