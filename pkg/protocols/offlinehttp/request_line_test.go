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

// rawAsteriskRequestPair is a saved request whose target is the server itself.
const rawAsteriskRequestPair = "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"

// TestOfflineHTTPAsteriskFormTarget covers an asterisk-form request target. The
// event path stays "*", but the url of that request is its origin: appending
// the asterisk to the host builds https://example.com*, which is not a url.
func TestOfflineHTTPAsteriskFormTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asterisk.txt")
	require.NoError(t, os.WriteFile(path, []byte(rawAsteriskRequestPair), 0o600))

	event := runRequestLinePair(t, path)

	require.Equal(t, "*", fmt.Sprint(event["path"]), "an asterisk-form target is not the event path")
	require.Equal(t, "https://example.com/", fmt.Sprint(event["matched"]), "an asterisk-form target must not be appended to the host")
	require.Equal(t, "example.com", fmt.Sprint(event["host"]), "the host is not the request host")
}

// rawHTTP2RequestResponsePair is a pair captured from an HTTP/2 session: Burp
// writes the request line's protocol without a minor version.
const rawHTTP2RequestResponsePair = "GET /admin/login?next=/home HTTP/2\r\nHost: example.com\r\nAccept: */*\r\n\r\nHTTP/2 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nhello world"

// TestOfflineHTTPHTTP2RequestLinePair covers a pair saved from an HTTP/2
// session. The go parser only accepts HTTP/X.Y in a request line, so the file
// failed to parse as a request and then as a response, and the template never
// ran on it. The request line needs the same normalization a status line gets.
func TestOfflineHTTPHTTP2RequestLinePair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pair-http2.txt")
	require.NoError(t, os.WriteFile(path, []byte(rawHTTP2RequestResponsePair), 0o600))

	event := runRequestLinePair(t, path)

	require.Equal(t, "/admin/login?next=/home", fmt.Sprint(event["path"]), "the path is not the request path")
	require.Equal(t, "https://example.com/admin/login?next=/home", fmt.Sprint(event["matched"]), "the matched value is not the request URL")
	require.Equal(t, "example.com", fmt.Sprint(event["host"]), "the host is not the request host")
}

// TestOfflineHTTPHostReachesTemplateContext covers a flow template: the host
// comes from the request line, so it has to be exported with the rest of the
// response variables. It was assigned after the export, so a later step of the
// flow read an empty variable.
func TestOfflineHTTPHostReachesTemplateContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pair.txt")
	require.NoError(t, os.WriteFile(path, []byte(rawRequestResponsePair), 0o600))

	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-request-line-flow",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	// template context is only kept for flow and multi-protocol templates
	executerOpts.Flow = "http(1)"
	ops := &operators.Operators{Matchers: []*matchers.Matcher{{
		Part:  "body",
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"hello world"},
	}}}
	require.NoError(t, ops.Compile())
	executerOpts.Operators = []*operators.Operators{ops}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(t.Context(), path)
	var got *output.InternalWrappedEvent
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(event *output.InternalWrappedEvent) {
		got = event
	}))
	require.NotNil(t, got, "the pair did not produce an event")

	hostValue, found := executerOpts.GetTemplateCtx(input.MetaInput).Get("_host")
	require.True(t, found, "the request-derived host is not in the template context: %v", executerOpts.GetTemplateCtx(input.MetaInput).GetAll())
	require.Equal(t, "example.com", fmt.Sprint(hostValue), "the request-derived host is not the request host")
}

// runDSLPair runs a pair or bare response through a DSL matcher and reports
// whether it matched.
func runDSLPair(t *testing.T, content, dsl string) bool {
	t.Helper()

	path := filepath.Join(t.TempDir(), "input.txt")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	options := testutils.DefaultOptions
	testutils.Init(options)

	request := &Request{}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-request-line-dsl",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	ops := &operators.Operators{Matchers: []*matchers.Matcher{{
		Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
		DSL:  []string{dsl},
	}}}
	require.NoError(t, ops.Compile())
	executerOpts.Operators = []*operators.Operators{ops}
	require.NoError(t, request.Compile(executerOpts))

	matched := false
	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), path), nil, nil, func(event *output.InternalWrappedEvent) {
		matched = event.OperatorsResult != nil && event.OperatorsResult.Matched
	}))
	return matched
}

// TestOfflineHTTPPairHasRequestTemplateVariables covers a saved pair: a DSL
// matcher can read Hostname, BaseURL and Path, with the values the http
// protocol builds for the same url.
func TestOfflineHTTPPairHasRequestTemplateVariables(t *testing.T) {
	require.True(t, runDSLPair(t, rawRequestResponsePair, "Hostname == 'example.com'"), "Hostname is not the request host")
	require.True(t, runDSLPair(t, rawRequestResponsePair, "Host == 'example.com'"), "Host is not the request hostname")
	require.True(t, runDSLPair(t, rawRequestResponsePair, "Scheme == 'https'"), "Scheme is not the request scheme")
	require.True(t, runDSLPair(t, rawRequestResponsePair, "RootURL == 'https://example.com'"), "RootURL is not the request origin")
	require.True(t, runDSLPair(t, rawRequestResponsePair, "Path == '/admin'"), "Path is not the request directory")
}

// TestOfflineHTTPBareResponseHasNoRequestTemplateVariables is the control: a
// bare response names no request, so it gets no request variables.
func TestOfflineHTTPBareResponseHasNoRequestTemplateVariables(t *testing.T) {
	bare := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nhello world"
	require.False(t, runDSLPair(t, bare, "Hostname == 'example.com'"), "a bare response must not match a request host")
	require.True(t, runDSLPair(t, bare, "contains(body, 'hello')"), "a bare response still matches on its body")
}
