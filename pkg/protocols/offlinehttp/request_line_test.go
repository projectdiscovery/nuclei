package offlinehttp

import (
	"fmt"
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

// rawRequestResponsePair is a saved request followed by its response, the shape
// a burp or devtools dump has.
const rawRequestResponsePair = "GET /admin/login?next=/home HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nhello world"

func runRequestLinePair(t *testing.T, path string) map[string]interface{} {
	t.Helper()

	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-request-line",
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

	var got *output.InternalWrappedEvent
	err := request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), path), nil, nil, func(event *output.InternalWrappedEvent) {
		got = event
	})
	require.NoError(t, err)
	require.NotNil(t, got, "the pair did not produce an event")
	return got.InternalEvent
}

// TestOfflineHTTPRequestLinePairUsesRequestURL covers a saved request/response
// pair: the path, host and matched-at come from the request line, not from the
// whole file.
func TestOfflineHTTPRequestLinePairUsesRequestURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pair.txt")
	require.NoError(t, os.WriteFile(path, []byte(rawRequestResponsePair), 0o600))

	event := runRequestLinePair(t, path)

	require.Equal(t, "/admin/login?next=/home", fmt.Sprint(event["path"]), "the path is not the request path")
	require.Equal(t, "https://example.com/admin/login?next=/home", fmt.Sprint(event["matched"]), "the matched value is not the request URL")
	require.Equal(t, "example.com", fmt.Sprint(event["host"]), "the host is not the request host")
}

// TestOfflineHTTPBareResponseKeepsFileIdentity is the control: a file with no
// request line still reports the file path as its identity.
func TestOfflineHTTPBareResponseKeepsFileIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "response.txt")
	bare := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nhello world"
	require.NoError(t, os.WriteFile(path, []byte(bare), 0o600))

	event := runRequestLinePair(t, path)

	require.Equal(t, path, fmt.Sprint(event["matched"]), "a bare response lost the file path identity")
	require.Equal(t, bare, fmt.Sprint(event["path"]), "a bare response no longer carries its content as the path")
}
