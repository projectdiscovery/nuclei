package templates

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	netHttp "net/http"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/globalmatchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

const requestIdentityTemplateHeader = `id: request-identity
info:
  name: Request identity
  author: test
  severity: info
`

func parseRequestIdentityTemplate(t *testing.T, requests string) *Template {
	t.Helper()
	source := []byte(requestIdentityTemplateHeader + requests)
	template := &Template{}
	require.NoError(t, yaml.Unmarshal(source, template))
	require.NoError(t, template.assignRequestIdentities(source))
	return template
}

func firstRequestBlockID(t *testing.T, requests string) string {
	t.Helper()
	template := parseRequestIdentityTemplate(t, requests)
	switch {
	case len(template.RequestsDNS) > 0:
		return template.RequestsDNS[0].RequestBlockID
	case len(template.RequestsFile) > 0:
		return template.RequestsFile[0].RequestBlockID
	case len(template.RequestsNetwork) > 0:
		return template.RequestsNetwork[0].RequestBlockID
	case len(template.RequestsHTTP) > 0:
		return template.RequestsHTTP[0].RequestBlockID
	case len(template.RequestsHeadless) > 0:
		return template.RequestsHeadless[0].RequestBlockID
	case len(template.RequestsSSL) > 0:
		return template.RequestsSSL[0].RequestBlockID
	case len(template.RequestsWebsocket) > 0:
		return template.RequestsWebsocket[0].RequestBlockID
	case len(template.RequestsWHOIS) > 0:
		return template.RequestsWHOIS[0].RequestBlockID
	case len(template.RequestsCode) > 0:
		return template.RequestsCode[0].RequestBlockID
	case len(template.RequestsJavascript) > 0:
		return template.RequestsJavascript[0].RequestBlockID
	}
	t.Fatal("template has no requests")
	return ""
}

func requireStructuralRequestBlockID(t *testing.T, protocol, identity string) {
	t.Helper()
	requireIdentityDigest(t, "v1:"+protocol+":sha256:", identity)
}

func requireStructuralRequestProbeID(t *testing.T, protocol, identity string) {
	t.Helper()
	requireIdentityDigest(t, "v1:"+protocol+":probe-sha256:", identity)
}

func requireIdentityDigest(t *testing.T, prefix, identity string) {
	t.Helper()
	require.True(t, strings.HasPrefix(identity, prefix), identity)
	digest := strings.TrimPrefix(identity, prefix)
	require.Len(t, digest, 64)
	_, err := hex.DecodeString(digest)
	require.NoError(t, err)
}

func probeIDsByValue(values, identities []string) map[string]string {
	result := make(map[string]string, len(values))
	for index, value := range values {
		result[value] = identities[index]
	}
	return result
}

func TestAssignRequestIdentitiesCoversEveryProtocol(t *testing.T) {
	template := parseRequestIdentityTemplate(t, `dns:
  - name: "{{FQDN}}"
    type: A
file:
  - extensions:
      - all
tcp:
  - host:
      - "{{Hostname}}"
    inputs:
      - data: PING
http:
  - path:
      - "{{BaseURL}}"
headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
ssl:
  - address: "{{Host}}:443"
  - address: "{{Host}}:8443"
  - address: "{{Host}}:9443"
  - address: "{{Host}}:10443"
websocket:
  - address: "{{BaseURL}}"
whois:
  - query: "{{Host}}"
code:
  - engine:
      - sh
    source: whoami
javascript:
  - id: explicit-js
    code: "true"
  - code: "false"
`)
	template.assignRequestOutputIDs()

	require.Equal(t, "dns_1", template.RequestsDNS[0].RequestID)
	require.Equal(t, "file_1", template.RequestsFile[0].RequestID)
	require.Equal(t, "tcp_1", template.RequestsNetwork[0].RequestID)
	require.Equal(t, "http_1", template.RequestsHTTP[0].RequestID)
	require.Equal(t, "headless_1", template.RequestsHeadless[0].RequestID)
	require.Equal(t, "websocket_1", template.RequestsWebsocket[0].RequestID)
	require.Equal(t, "whois_1", template.RequestsWHOIS[0].RequestID)
	require.Equal(t, "code_1", template.RequestsCode[0].RequestID)
	for i, want := range []string{"ssl_1", "ssl_2", "ssl_3", "ssl_4"} {
		require.Equal(t, want, template.RequestsSSL[i].RequestID)
	}
	require.Equal(t, "explicit-js", template.RequestsJavascript[0].RequestID)
	require.Equal(t, "javascript_2", template.RequestsJavascript[1].RequestID)

	requireStructuralRequestBlockID(t, "dns", template.RequestsDNS[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "file", template.RequestsFile[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "tcp", template.RequestsNetwork[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "http", template.RequestsHTTP[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "headless", template.RequestsHeadless[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "websocket", template.RequestsWebsocket[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "whois", template.RequestsWHOIS[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "code", template.RequestsCode[0].RequestBlockID)
	sslIDs := map[string]struct{}{}
	for _, request := range template.RequestsSSL {
		requireStructuralRequestBlockID(t, "ssl", request.RequestBlockID)
		sslIDs[request.RequestBlockID] = struct{}{}
		require.Empty(t, request.ID, "output identity must not rewrite the template request id")
	}
	require.Len(t, sslIDs, 4)
	require.Equal(t, "v1:javascript:explicit:explicit-js", template.RequestsJavascript[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "javascript", template.RequestsJavascript[1].RequestBlockID)
}

func TestAssignRequestIdentitiesRejectsMismatchedSource(t *testing.T) {
	template := parseRequestIdentityTemplate(t, `http:
  - path:
      - "{{BaseURL}}/a"
`)
	other := []byte(requestIdentityTemplateHeader + `http:
  - path:
      - "{{BaseURL}}/a"
  - path:
      - "{{BaseURL}}/b"
`)
	require.Error(t, template.assignRequestIdentities(other))
}

func TestAssignRequestOutputIDsIsRepeatable(t *testing.T) {
	template := &Template{RequestsHTTP: []*http.Request{{ID: "login"}, {}}}

	template.assignRequestOutputIDs()
	first := []string{template.RequestsHTTP[0].RequestID, template.RequestsHTTP[1].RequestID}
	template.assignRequestOutputIDs()

	require.Equal(t, []string{"login", "http_2"}, first)
	require.Equal(t, first, []string{template.RequestsHTTP[0].RequestID, template.RequestsHTTP[1].RequestID})
}

func TestRequestBlockIDSeparatesExplicitAndGeneratedRequestIDs(t *testing.T) {
	template := parseRequestIdentityTemplate(t, `http:
  - id: http_2
    path:
      - "{{BaseURL}}/explicit"
  - path:
      - "{{BaseURL}}/generated"
`)
	template.validateAllRequestIDs()
	template.assignRequestOutputIDs()

	require.Equal(t, "http_2", template.RequestsHTTP[0].RequestID)
	require.Equal(t, "http_2", template.RequestsHTTP[1].RequestID)
	require.Equal(t, "v1:http:explicit:http_2", template.RequestsHTTP[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "http", template.RequestsHTTP[1].RequestBlockID)
}

func TestRequestBlockIDUsesStructuralIdentityForDuplicateExplicitIDs(t *testing.T) {
	template := parseRequestIdentityTemplate(t, `http:
  - id: login
    path:
      - "{{BaseURL}}/first"
  - id: login
    path:
      - "{{BaseURL}}/first"
  - id: login
    path:
      - "{{BaseURL}}/second"
  - id: status
    path:
      - "{{BaseURL}}/status"
`)

	requireStructuralRequestBlockID(t, "http", template.RequestsHTTP[0].RequestBlockID)
	require.Equal(t, template.RequestsHTTP[0].RequestBlockID, template.RequestsHTTP[1].RequestBlockID)
	require.NotEqual(t, template.RequestsHTTP[0].RequestBlockID, template.RequestsHTTP[2].RequestBlockID)
	require.Equal(t, "v1:http:explicit:status", template.RequestsHTTP[3].RequestBlockID)
}

func TestRequestBlockIDAllowsSameExplicitIDAcrossProtocols(t *testing.T) {
	template := parseRequestIdentityTemplate(t, `http:
  - id: probe
    path:
      - "{{BaseURL}}"
dns:
  - id: probe
    name: "{{FQDN}}"
    type: A
`)

	require.Equal(t, "v1:http:explicit:probe", template.RequestsHTTP[0].RequestBlockID)
	require.Equal(t, "v1:dns:explicit:probe", template.RequestsDNS[0].RequestBlockID)
}

func TestExplicitRequestBlockIDIsDurableAcrossDefinitionChanges(t *testing.T) {
	first := firstRequestBlockID(t, `http:
  - id: login
    path:
      - "{{BaseURL}}/old"
`)
	second := firstRequestBlockID(t, `http:
  - id: login
    method: POST
    path:
      - "{{BaseURL}}/new"
`)

	require.Equal(t, "v1:http:explicit:login", first)
	require.Equal(t, first, second)
}

func TestUnnamedRequestBlockIDIsStableAcrossReordering(t *testing.T) {
	first := parseRequestIdentityTemplate(t, `http:
  - path:
      - "{{BaseURL}}/a"
  - path:
      - "{{BaseURL}}/b"
`)
	second := parseRequestIdentityTemplate(t, `http:
  - path:
      - "{{BaseURL}}/b"
  - path:
      - "{{BaseURL}}/a"
`)

	firstByPath := map[string]string{}
	for _, request := range first.RequestsHTTP {
		firstByPath[request.Path[0]] = request.RequestBlockID
	}
	for _, request := range second.RequestsHTTP {
		require.Equal(t, firstByPath[request.Path[0]], request.RequestBlockID)
	}
}

func TestHTTPPathProbeIDsSurviveReorderAndInsertion(t *testing.T) {
	first := parseRequestIdentityTemplate(t, `http:
  - method: GET
    path:
      - "{{BaseURL}}/a"
      - "{{BaseURL}}/b"
`)
	second := parseRequestIdentityTemplate(t, `http:
  - method: GET
    path:
      - "{{BaseURL}}/b"
      - "{{BaseURL}}/new"
      - "{{BaseURL}}/a"
`)

	firstByPath := probeIDsByValue(first.RequestsHTTP[0].Path, first.RequestsHTTP[0].RequestProbeIDs)
	secondByPath := probeIDsByValue(second.RequestsHTTP[0].Path, second.RequestsHTTP[0].RequestProbeIDs)
	require.Equal(t, firstByPath["{{BaseURL}}/a"], secondByPath["{{BaseURL}}/a"])
	require.Equal(t, firstByPath["{{BaseURL}}/b"], secondByPath["{{BaseURL}}/b"])
	require.NotEqual(t, secondByPath["{{BaseURL}}/new"], secondByPath["{{BaseURL}}/a"])
	require.NotEqual(t, first.RequestsHTTP[0].RequestBlockID, second.RequestsHTTP[0].RequestBlockID, "the per-probe identity must remain stable even when the block identity changes")
	for _, identity := range second.RequestsHTTP[0].RequestProbeIDs {
		requireStructuralRequestProbeID(t, "http", identity)
	}
}

func TestHTTPRawProbeIDsSurviveReorderAndInsertion(t *testing.T) {
	const firstRaw = `      - |
        POST /same HTTP/1.1
        Host: {{Hostname}}

        first
`
	const secondRaw = `      - |
        POST /same HTTP/1.1
        Host: {{Hostname}}

        second
`
	const newRaw = `      - |
        POST /same HTTP/1.1
        Host: {{Hostname}}

        new
`
	first := parseRequestIdentityTemplate(t, "http:\n  - raw:\n"+firstRaw+secondRaw)
	second := parseRequestIdentityTemplate(t, "http:\n  - raw:\n"+secondRaw+newRaw+firstRaw)

	firstByRaw := probeIDsByValue(first.RequestsHTTP[0].Raw, first.RequestsHTTP[0].RequestProbeIDs)
	secondByRaw := probeIDsByValue(second.RequestsHTTP[0].Raw, second.RequestsHTTP[0].RequestProbeIDs)
	firstBody := first.RequestsHTTP[0].Raw[0]
	secondBody := first.RequestsHTTP[0].Raw[1]
	newBody := second.RequestsHTTP[0].Raw[1]
	require.Equal(t, firstByRaw[firstBody], secondByRaw[firstBody])
	require.Equal(t, firstByRaw[secondBody], secondByRaw[secondBody])
	require.NotEqual(t, secondByRaw[newBody], secondByRaw[firstBody])
}

func TestNetworkHostProbeIDsSurviveReorderAndInsertion(t *testing.T) {
	first := parseRequestIdentityTemplate(t, `tcp:
  - host:
      - "{{Hostname}}"
      - "tls://{{Hostname}}"
    inputs:
      - data: PING
`)
	second := parseRequestIdentityTemplate(t, `tcp:
  - host:
      - "tls://{{Hostname}}"
      - "{{Hostname}}:9000"
      - "{{Hostname}}"
    inputs:
      - data: PING
`)

	firstByHost := probeIDsByValue(first.RequestsNetwork[0].Address, first.RequestsNetwork[0].RequestProbeIDs)
	secondByHost := probeIDsByValue(second.RequestsNetwork[0].Address, second.RequestsNetwork[0].RequestProbeIDs)
	require.Equal(t, firstByHost["{{Hostname}}"], secondByHost["{{Hostname}}"])
	require.Equal(t, firstByHost["tls://{{Hostname}}"], secondByHost["tls://{{Hostname}}"])
	require.NotEqual(t, secondByHost["{{Hostname}}:9000"], secondByHost["{{Hostname}}"])
	for _, identity := range second.RequestsNetwork[0].RequestProbeIDs {
		requireStructuralRequestProbeID(t, "tcp", identity)
	}
}

func TestRequestProbeIDUsesProjectedBlockDefinition(t *testing.T) {
	first := parseRequestIdentityTemplate(t, `http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "username={{username}}"
    payloads:
      username:
        - alice
    matchers:
      - type: word
        words:
          - first
`)
	changedEvidence := parseRequestIdentityTemplate(t, `http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "username={{username}}"
    payloads:
      username:
        - bob
    matchers:
      - type: regex
        regex:
          - second
`)
	changedCore := parseRequestIdentityTemplate(t, `http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "account={{username}}"
`)

	require.Equal(t, first.RequestsHTTP[0].RequestProbeIDs, changedEvidence.RequestsHTTP[0].RequestProbeIDs)
	require.NotEqual(t, first.RequestsHTTP[0].RequestProbeIDs, changedCore.RequestsHTTP[0].RequestProbeIDs)
}

func TestUnnamedRequestBlockIDIgnoresMatcherExtractorPayloadAndExecutionEdits(t *testing.T) {
	base := firstRequestBlockID(t, `http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "username={{username}}"
    payloads:
      username:
        - alice
    attack: batteringram
    threads: 1
    matchers-condition: and
    matchers:
      - type: word
        name: detection
        words:
          - ok
    extractors:
      - type: regex
        name: token
        internal: true
        regex:
          - "token=(.+)"
`)
	changed := firstRequestBlockID(t, `http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "username={{username}}"
    payloads:
      username:
        - bob
    attack: clusterbomb
    threads: 20
    redirects: true
    max-redirects: 7
    unsafe: true
    matchers:
      - type: regex
        name: detection
        part: header
        regex:
          - "success-[0-9]+"
    extractors:
      - type: json
        name: token
        internal: true
        json:
          - ".session"
`)
	differentPayloadKey := firstRequestBlockID(t, `http:
  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "username={{username}}"
    payloads:
      account:
        - alice
    matchers:
      - type: word
        name: detection
        words:
          - ok
    extractors:
      - type: regex
        name: token
        internal: true
        regex:
          - "token=(.+)"
`)

	require.Equal(t, base, changed)
	require.NotEqual(t, base, differentPayloadKey)
}

func TestUnnamedRequestBlockIDRetainsOperatorRoles(t *testing.T) {
	block := func(matcherName, matcherInternal, extractorInternal string) string {
		return firstRequestBlockID(t, `http:
  - path:
      - "{{BaseURL}}/login"
    matchers:
      - type: word
        name: `+matcherName+`
        internal: `+matcherInternal+`
        words:
          - ok
    extractors:
      - type: regex
        name: token
        internal: `+extractorInternal+`
        regex:
          - "token=(.+)"
`)
	}

	base := block("detection", "false", "true")
	require.NotEqual(t, base, block("alternate", "false", "true"))
	require.NotEqual(t, base, block("detection", "true", "true"))
	require.NotEqual(t, base, block("detection", "false", "false"))
}

func TestUnnamedRequestBlockIDChangesWithCoreProbeDefinition(t *testing.T) {
	block := func(method, path, body string) string {
		return firstRequestBlockID(t, `http:
  - method: `+method+`
    path:
      - "`+path+`"
    body: `+body+`
`)
	}

	base := block("GET", "{{BaseURL}}/a", "alpha")
	require.NotEqual(t, base, block("POST", "{{BaseURL}}/a", "alpha"))
	require.NotEqual(t, base, block("GET", "{{BaseURL}}/b", "alpha"))
	require.NotEqual(t, base, block("GET", "{{BaseURL}}/a", "beta"))

	raw := func(body string) string {
		return firstRequestBlockID(t, `http:
  - raw:
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}

        `+body+`
`)
	}
	require.NotEqual(t, raw("alpha"), raw("beta"))
}

func TestProjectedUnnamedRequestBlockIDCollisionFallsBackToFullDefinition(t *testing.T) {
	block := func(word string) string {
		return `  - path:
      - "{{BaseURL}}/same"
    matchers:
      - type: word
        words:
          - ` + word + `
`
	}
	template := parseRequestIdentityTemplate(t, "http:\n"+block("first")+block("second"))
	projected := firstRequestBlockID(t, "http:\n"+block("first"))

	first, second := template.RequestsHTTP[0], template.RequestsHTTP[1]
	requireStructuralRequestBlockID(t, "http", first.RequestBlockID)
	requireStructuralRequestBlockID(t, "http", second.RequestBlockID)
	require.NotEqual(t, first.RequestBlockID, second.RequestBlockID)
	require.NotEqual(t, projected, first.RequestBlockID, "colliding blocks hash their full definition")
	require.NotEqual(t, first.RequestProbeIDs, second.RequestProbeIDs)
}

func TestIdenticalUnnamedRequestBlocksShareIdentity(t *testing.T) {
	template := parseRequestIdentityTemplate(t, `http:
  - path:
      - "{{BaseURL}}/same"
  - path:
      - "{{BaseURL}}/same"
`)

	require.Equal(t, template.RequestsHTTP[0].RequestBlockID, template.RequestsHTTP[1].RequestBlockID)
	require.Equal(t, template.RequestsHTTP[0].RequestProbeIDs, template.RequestsHTTP[1].RequestProbeIDs)
}

func TestRequestBlockIDCrossProtocolStabilityAndProbeChanges(t *testing.T) {
	stable := []struct {
		name          string
		first, second string
	}{
		{
			name:   "dns execution settings",
			first:  "dns:\n  - name: \"{{FQDN}}\"\n    type: A\n    retries: 1\n    resolvers:\n      - 1.1.1.1\n",
			second: "dns:\n  - name: \"{{FQDN}}\"\n    type: A\n    retries: 5\n    resolvers:\n      - 8.8.8.8\n",
		},
		{
			name:   "file traversal settings",
			first:  "file:\n  - extensions:\n      - yaml\n    max-size: 1Mb\n",
			second: "file:\n  - extensions:\n      - yaml\n    max-size: 10Mb\n    no-recursive: true\n",
		},
		{
			name:   "network read settings",
			first:  "tcp:\n  - host:\n      - \"{{Hostname}}\"\n    inputs:\n      - data: PING\n    read-size: 1024\n",
			second: "tcp:\n  - host:\n      - \"{{Hostname}}\"\n    inputs:\n      - data: PING\n    read-size: 4096\n    read-all: true\n",
		},
		{
			name:   "ssl client implementation",
			first:  "ssl:\n  - address: \"{{Host}}:443\"\n    scan_mode: ctls\n",
			second: "ssl:\n  - address: \"{{Host}}:443\"\n    scan_mode: ztls\n",
		},
		{
			name:   "code precondition",
			first:  "code:\n  - engine:\n      - sh\n    source: whoami\n    pre-condition: \"true\"\n",
			second: "code:\n  - engine:\n      - sh\n    source: whoami\n    pre-condition: \"false\"\n",
		},
		{
			name:   "javascript payload values",
			first:  "javascript:\n  - code: \"Execute({{username}})\"\n    payloads:\n      username:\n        - alice\n    threads: 1\n    attack: batteringram\n",
			second: "javascript:\n  - code: \"Execute({{username}})\"\n    payloads:\n      username:\n        - bob\n    threads: 10\n    attack: clusterbomb\n",
		},
		{
			name:   "websocket payload values",
			first:  "websocket:\n  - address: \"{{BaseURL}}/socket\"\n    payloads:\n      message:\n        - one\n",
			second: "websocket:\n  - address: \"{{BaseURL}}/socket\"\n    payloads:\n      message:\n        - two\n",
		},
	}
	for _, test := range stable {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, firstRequestBlockID(t, test.first), firstRequestBlockID(t, test.second))
		})
	}

	changed := []struct {
		name          string
		first, second string
	}{
		{name: "dns name", first: "dns:\n  - name: \"{{FQDN}}\"\n    type: A\n", second: "dns:\n  - name: \"api.{{FQDN}}\"\n    type: A\n"},
		{name: "file extension", first: "file:\n  - extensions:\n      - yaml\n", second: "file:\n  - extensions:\n      - json\n"},
		{name: "file denylist", first: "file:\n  - extensions:\n      - all\n    denylist:\n      - png\n", second: "file:\n  - extensions:\n      - all\n    denylist:\n      - zip\n"},
		{name: "network input", first: "tcp:\n  - host:\n      - \"{{Hostname}}\"\n    inputs:\n      - data: PING\n", second: "tcp:\n  - host:\n      - \"{{Hostname}}\"\n    inputs:\n      - data: HELLO\n"},
		{name: "ssl address", first: "ssl:\n  - address: \"{{Host}}:443\"\n", second: "ssl:\n  - address: \"{{Host}}:8443\"\n"},
		{name: "code source", first: "code:\n  - engine:\n      - sh\n    source: whoami\n", second: "code:\n  - engine:\n      - sh\n    source: id\n"},
		{name: "javascript code", first: "javascript:\n  - code: ExecuteA()\n", second: "javascript:\n  - code: ExecuteB()\n"},
		{name: "websocket address", first: "websocket:\n  - address: \"{{BaseURL}}/a\"\n", second: "websocket:\n  - address: \"{{BaseURL}}/b\"\n"},
		{name: "whois query", first: "whois:\n  - query: \"{{Host}}\"\n", second: "whois:\n  - query: example.com\n"},
	}
	for _, test := range changed {
		t.Run(test.name, func(t *testing.T) {
			require.NotEqual(t, firstRequestBlockID(t, test.first), firstRequestBlockID(t, test.second))
		})
	}
}

type resultIdentity struct {
	requestID  string
	probeIndex int
	path       string
}

type staticPreprocessor map[string]string

func (preprocessor staticPreprocessor) ProcessNReturnData(data []byte) ([]byte, map[string]interface{}) {
	replacements := make(map[string]interface{}, len(preprocessor))
	for expression, value := range preprocessor {
		data = bytes.ReplaceAll(data, []byte(expression), []byte(value))
		replacements[expression] = value
	}
	return data, replacements
}

func (preprocessor staticPreprocessor) Exists(data []byte) bool {
	for expression := range preprocessor {
		if bytes.Contains(data, []byte(expression)) {
			return true
		}
	}
	return false
}

func executeTemplateSource(t *testing.T, source, input string) []*output.ResultEvent {
	t.Helper()
	testutils.Init(testutils.DefaultOptions)
	executor := testutils.NewMockExecuterOptions(testutils.DefaultOptions, nil)
	t.Cleanup(executor.RateLimiter.Stop)

	template, err := ParseTemplateFromReader(strings.NewReader(source), nil, executor)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), input))
	ctx.OnResult = func(*output.InternalWrappedEvent) {}
	results, err := template.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err)
	return results
}

func parseTemplateSourceWithPreprocessor(t *testing.T, source string, preprocessor Preprocessor) *Template {
	t.Helper()
	testutils.Init(testutils.DefaultOptions)
	executor := testutils.NewMockExecuterOptions(testutils.DefaultOptions, nil)
	t.Cleanup(executor.RateLimiter.Stop)
	template, err := ParseTemplateFromReader(strings.NewReader(source), preprocessor, executor)
	require.NoError(t, err)
	return template
}

func identitiesOf(t *testing.T, results []*output.ResultEvent) []resultIdentity {
	t.Helper()
	identities := make([]resultIdentity, 0, len(results))
	for _, result := range results {
		identity := resultIdentity{requestID: result.RequestID, probeIndex: result.RequestProbeIndex}
		if parsed, err := url.Parse(result.Matched); err == nil && parsed.Scheme != "" {
			identity.path = parsed.Path
		}
		identities = append(identities, identity)
	}
	sort.Slice(identities, func(i, j int) bool {
		return fmt.Sprint(identities[i]) < fmt.Sprint(identities[j])
	})
	return identities
}

func newOKServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(netHttp.HandlerFunc(func(w netHttp.ResponseWriter, _ *netHttp.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestHTTPResultRequestIdentity(t *testing.T) {
	server := newOKServer(t)
	const source = `id: request-identity-http
info:
  name: Request identity http
  author: test
  severity: info
http:
  - id: login
    method: GET
    path:
      - "{{BaseURL}}/a?user={{user}}&nonce={{randstr}}"
      - "{{BaseURL}}/b?user={{user}}&nonce={{randstr}}"
    payloads:
      user:
        - alice
        - bob
    matchers:
      - type: word
        words:
          - ok
  - method: GET
    path:
      - "{{BaseURL}}/c?nonce={{randstr}}"
    matchers:
      - type: word
        words:
          - ok
`
	want := []resultIdentity{
		{requestID: "http_2", probeIndex: 1, path: "/c"},
		{requestID: "login", probeIndex: 1, path: "/a"},
		{requestID: "login", probeIndex: 1, path: "/a"},
		{requestID: "login", probeIndex: 2, path: "/b"},
		{requestID: "login", probeIndex: 2, path: "/b"},
	}

	first := executeTemplateSource(t, source, server.URL)
	second := executeTemplateSource(t, source, server.URL)

	require.Equal(t, want, identitiesOf(t, first), "payload iteration must not change the static path ordinal")
	require.Equal(t, identitiesOf(t, first), identitiesOf(t, second), "identity must be stable across runs")
	require.NotEqual(t, first[0].Matched, second[0].Matched, "runtime nonce must vary while identity stays fixed")
	firstProbeIDs := probeIDsByMatchedPath(t, first)
	require.Equal(t, firstProbeIDs, probeIDsByMatchedPath(t, second))
	require.NotEqual(t, firstProbeIDs["/a"], firstProbeIDs["/b"])
	require.NotEmpty(t, firstProbeIDs["/c"])
}

func TestHTTPSingleBlockWithoutIDUsesPositionalIdentity(t *testing.T) {
	server := newOKServer(t)
	const source = `id: request-identity-http-single
info:
  name: Request identity http single
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/only"
    matchers:
      - type: word
        words:
          - ok
`
	results := executeTemplateSource(t, source, server.URL)

	require.Equal(t, []resultIdentity{{requestID: "http_1", probeIndex: 1, path: "/only"}}, identitiesOf(t, results))

	encoded, err := json.Marshal(results[0])
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"request-id":"http_1"`)
	require.Contains(t, string(encoded), `"request-probe-index":1`)
	require.Contains(t, string(encoded), `"request-probe-id":"`+results[0].RequestProbeID+`"`)
	require.Contains(t, string(encoded), `"template-id":"request-identity-http-single"`)
	requireStructuralRequestProbeID(t, "http", results[0].RequestProbeID)
}

func TestHTTPDuplicateExplicitIDsCompileWithStructuralIdentity(t *testing.T) {
	server := newOKServer(t)
	const source = `id: request-identity-http-duplicate-explicit
info:
  name: Request identity http duplicate explicit
  author: test
  severity: info
http:
  - id: login
    method: GET
    path:
      - "{{BaseURL}}/first"
    matchers:
      - type: word
        words:
          - ok
  - id: login
    method: GET
    path:
      - "{{BaseURL}}/second"
    matchers:
      - type: word
        words:
          - ok
`

	results := executeTemplateSource(t, source, server.URL)
	require.Len(t, results, 2)
	require.Equal(t, "login", results[0].RequestID)
	require.Equal(t, "login", results[1].RequestID)
	requireStructuralRequestBlockID(t, "http", results[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "http", results[1].RequestBlockID)
	require.NotEqual(t, results[0].RequestBlockID, results[1].RequestBlockID)
	require.NotEqual(t, results[0].RequestProbeID, results[1].RequestProbeID)
}

func TestPreprocessedRequestBlockIDStableAcrossParses(t *testing.T) {
	testutils.Init(testutils.DefaultOptions)
	const source = `id: request-identity-preprocessor
info:
  name: Request identity preprocessor
  author: test
  severity: info
http:
  - method: POST
    path:
      - "{{BaseURL}}/{{randstr}}"
    body: {{randstr}}
    matchers:
      - type: word
        words:
          - ok
`
	parse := func() *Template {
		executor := testutils.NewMockExecuterOptions(testutils.DefaultOptions, nil)
		t.Cleanup(executor.RateLimiter.Stop)
		template, err := ParseTemplateFromReader(strings.NewReader(source), nil, executor)
		require.NoError(t, err)
		return template
	}

	first := parse()
	second := parse()

	require.NotEqual(t, first.RequestsHTTP[0].Path, second.RequestsHTTP[0].Path)
	require.NotEqual(t, first.RequestsHTTP[0].Body, second.RequestsHTTP[0].Body)
	require.Equal(t, first.RequestsHTTP[0].RequestBlockID, second.RequestsHTTP[0].RequestBlockID)
	require.Equal(t, first.RequestsHTTP[0].RequestProbeIDs, second.RequestsHTTP[0].RequestProbeIDs)
	requireStructuralRequestBlockID(t, "http", first.RequestsHTTP[0].RequestBlockID)
	requireStructuralRequestProbeID(t, "http", first.RequestsHTTP[0].RequestProbeIDs[0])
}

func TestRandstrLeavesUnchangedRequestBlockIDs(t *testing.T) {
	const header = `id: request-identity-randstr-siblings
info:
  name: Request identity randstr siblings
  author: test
  severity: info
`
	const unchanged = `  - method: GET
    path:
      - "{{BaseURL}}/status"
      - "{{BaseURL}}/health"
    matchers:
      - type: word
        words:
          - ok
`
	const sibling = `  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "user=admin"
`
	const randomSibling = `  - method: POST
    path:
      - "{{BaseURL}}/login"
    body: "user={{randstr}}"
`
	plain := parseTemplateSourceWithPreprocessor(t, header+"http:\n"+unchanged+sibling, nil)
	randomBlock := parseTemplateSourceWithPreprocessor(t, header+"http:\n"+unchanged+randomSibling, nil)
	randomVariable := parseTemplateSourceWithPreprocessor(t, header+"variables:\n  token: \"{{randstr}}\"\nhttp:\n"+unchanged+sibling, nil)

	for _, template := range []*Template{randomBlock, randomVariable} {
		require.Equal(t, plain.RequestsHTTP[0].RequestBlockID, template.RequestsHTTP[0].RequestBlockID)
		require.Equal(t, plain.RequestsHTTP[0].RequestProbeIDs, template.RequestsHTTP[0].RequestProbeIDs)
	}
	require.Equal(t, plain.RequestsHTTP[1].RequestBlockID, randomVariable.RequestsHTTP[1].RequestBlockID)
	require.NotEqual(t, plain.RequestsHTTP[1].RequestBlockID, randomBlock.RequestsHTTP[1].RequestBlockID)
}

func TestTypedPreprocessorRequestIdentityParses(t *testing.T) {
	const source = `id: request-identity-typed-preprocessor
info:
  name: Request identity typed preprocessor
  author: test
  severity: info
http:
  - method: "{{method}}"
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - ok
`
	parse := func(method string) *Template {
		return parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{method}}": method})
	}

	get := parse("GET")
	post := parse("POST")
	require.Equal(t, "GET", get.RequestsHTTP[0].Method.String())
	require.Equal(t, "POST", post.RequestsHTTP[0].Method.String())
	require.Equal(t, get.RequestsHTTP[0].RequestBlockID, post.RequestsHTTP[0].RequestBlockID)
	require.Equal(t, get.RequestsHTTP[0].RequestProbeIDs, post.RequestsHTTP[0].RequestProbeIDs)
	requireStructuralRequestBlockID(t, "http", get.RequestsHTTP[0].RequestBlockID)
	requireStructuralRequestProbeID(t, "http", get.RequestsHTTP[0].RequestProbeIDs[0])
}

func TestPreprocessedExplicitRequestIDUsesStableSourceIdentity(t *testing.T) {
	const source = `id: request-identity-explicit-preprocessor
info:
  name: Request identity explicit preprocessor
  author: test
  severity: info
http:
  - id: "{{request_id}}"
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - ok
`
	first := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{request_id}}": "first"})
	second := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{request_id}}": "second"})

	require.Equal(t, "first", first.RequestsHTTP[0].ID)
	require.Equal(t, "second", second.RequestsHTTP[0].ID)
	require.Equal(t, "first", first.RequestsHTTP[0].RequestID)
	require.Equal(t, "second", second.RequestsHTTP[0].RequestID)
	require.Equal(t, first.RequestsHTTP[0].RequestBlockID, second.RequestsHTTP[0].RequestBlockID)
	require.Contains(t, first.RequestsHTTP[0].RequestBlockID, ":explicit:nuclei_request_identity_")
	require.Equal(t, first.RequestsHTTP[0].RequestProbeIDs, second.RequestsHTTP[0].RequestProbeIDs)
}

func TestNestedPreprocessorRequestIdentityIsStable(t *testing.T) {
	const source = `id: request-identity-nested-preprocessor
info:
  name: Request identity nested preprocessor
  author: test
  severity: info
http:
  - path:
      - "{{BaseURL}}/"
    headers:
      X-Identity: "{{header_value}}"
    matchers:
      - type: word
        words:
          - ok
`
	first := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{header_value}}": "first"})
	second := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{header_value}}": "second"})

	require.Equal(t, "first", first.RequestsHTTP[0].Headers["X-Identity"])
	require.Equal(t, "second", second.RequestsHTTP[0].Headers["X-Identity"])
	require.Equal(t, first.RequestsHTTP[0].RequestBlockID, second.RequestsHTTP[0].RequestBlockID)
	require.Equal(t, first.RequestsHTTP[0].RequestProbeIDs, second.RequestsHTTP[0].RequestProbeIDs)
}

func TestPreprocessedRequestIdentitySupportsAliasesAndJSON(t *testing.T) {
	t.Run("requests alias", func(t *testing.T) {
		const source = `id: request-identity-requests-alias
info:
  name: Request identity requests alias
  author: test
  severity: info
requests:
  - method: "{{method}}"
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - ok
`
		first := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{method}}": "GET"})
		second := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{method}}": "POST"})
		require.Equal(t, first.RequestsHTTP[0].RequestBlockID, second.RequestsHTTP[0].RequestBlockID)
		require.Equal(t, first.RequestsHTTP[0].RequestProbeIDs, second.RequestsHTTP[0].RequestProbeIDs)
	})

	t.Run("network alias", func(t *testing.T) {
		const source = `id: request-identity-network-alias
info:
  name: Request identity network alias
  author: test
  severity: info
network:
  - host:
      - "{{Hostname}}"
    inputs:
      - data: "{{input}}"
    matchers:
      - type: word
        words:
          - ok
`
		first := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{input}}": "PING"})
		second := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{input}}": "PONG"})
		require.Equal(t, first.RequestsNetwork[0].RequestBlockID, second.RequestsNetwork[0].RequestBlockID)
		require.Equal(t, first.RequestsNetwork[0].RequestProbeIDs, second.RequestsNetwork[0].RequestProbeIDs)
	})

	t.Run("json", func(t *testing.T) {
		const source = `{
  "id": "request-identity-json",
  "info": {"name": "Request identity JSON", "author": "test", "severity": "info"},
  "http": [{
    "method": "{{method}}",
    "path": ["{{BaseURL}}/"],
    "matchers": [{"type": "word", "words": ["ok"]}]
  }]
}`
		first := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{method}}": "GET"})
		second := parseTemplateSourceWithPreprocessor(t, source, staticPreprocessor{"{{method}}": "POST"})
		require.Equal(t, first.RequestsHTTP[0].RequestBlockID, second.RequestsHTTP[0].RequestBlockID)
		require.Equal(t, first.RequestsHTTP[0].RequestProbeIDs, second.RequestsHTTP[0].RequestProbeIDs)
	})
}

func TestFlowResultRequestIdentityKeepsFlowSemantics(t *testing.T) {
	server := newOKServer(t)
	const source = `id: request-identity-flow
info:
  name: Request identity flow
  author: test
  severity: info
flow: http(1) && http(2)
http:
  - method: GET
    path:
      - "{{BaseURL}}/first"
    matchers:
      - type: word
        words:
          - ok
  - method: GET
    path:
      - "{{BaseURL}}/second"
    matchers:
      - type: word
        words:
          - ok
`
	results := executeTemplateSource(t, source, server.URL)

	require.Equal(t, []resultIdentity{
		{requestID: "http_1", probeIndex: 1, path: "/first"},
		{requestID: "http_2", probeIndex: 1, path: "/second"},
	}, identitiesOf(t, results))
	requireStructuralRequestBlockID(t, "http", results[0].RequestBlockID)
	requireStructuralRequestBlockID(t, "http", results[1].RequestBlockID)
	require.NotEqual(t, results[0].RequestBlockID, results[1].RequestBlockID)
	for _, result := range results {
		requireStructuralRequestProbeID(t, "http", result.RequestProbeID)
	}
}

func startLineServer(t *testing.T, reply string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
					return
				}
				_, _ = conn.Write([]byte(reply))
			}(conn)
		}
	}()
	return listener.Addr().String()
}

func TestNetworkResultRequestIdentityDistinguishesHosts(t *testing.T) {
	firstAddress := startLineServer(t, "pong")
	secondAddress := startLineServer(t, "pong")
	source := fmt.Sprintf(`id: request-identity-tcp
info:
  name: Request identity tcp
  author: test
  severity: info
tcp:
  - host:
      - "{{Hostname}}"
      - "%s"
    inputs:
      - data: "ping\r\n"
    read-size: 8
    matchers:
      - type: word
        words:
          - pong
`, secondAddress)

	byHost := func(results []*output.ResultEvent) map[string]resultIdentity {
		identities := make(map[string]resultIdentity, len(results))
		for _, result := range results {
			identities[result.Matched] = resultIdentity{requestID: result.RequestID, probeIndex: result.RequestProbeIndex}
		}
		return identities
	}
	want := map[string]resultIdentity{
		firstAddress:  {requestID: "tcp_1", probeIndex: 1},
		secondAddress: {requestID: "tcp_1", probeIndex: 2},
	}

	first := executeTemplateSource(t, source, firstAddress)
	second := executeTemplateSource(t, source, firstAddress)
	require.Equal(t, want, byHost(first))
	require.Equal(t, want, byHost(second))
	firstProbeIDs := map[string]string{}
	for _, result := range first {
		firstProbeIDs[result.Matched] = result.RequestProbeID
		requireStructuralRequestProbeID(t, "tcp", result.RequestProbeID)
	}
	for _, result := range second {
		require.Equal(t, firstProbeIDs[result.Matched], result.RequestProbeID)
	}
	require.NotEqual(t, firstProbeIDs[firstAddress], firstProbeIDs[secondAddress])
}

func TestSSLSiblingRequestBlocksHaveDistinctIdentity(t *testing.T) {
	server := httptest.NewTLSServer(netHttp.HandlerFunc(func(w netHttp.ResponseWriter, _ *netHttp.Request) {}))
	t.Cleanup(server.Close)
	address := strings.TrimPrefix(server.URL, "https://")
	const source = `id: request-identity-ssl
info:
  name: Request identity ssl
  author: test
  severity: info
ssl:
  - address: "{{Host}}:{{Port}}"
    min_version: tls12
    max_version: tls12
    matchers:
      - type: dsl
        dsl:
          - 'tls_version == "tls12"'
  - address: "{{Host}}:{{Port}}"
    min_version: tls13
    max_version: tls13
    matchers:
      - type: dsl
        dsl:
          - 'tls_version == "tls13"'
`
	want := []resultIdentity{{requestID: "ssl_1"}, {requestID: "ssl_2"}}

	require.Equal(t, want, identitiesOf(t, executeTemplateSource(t, source, address)))
	require.Equal(t, want, identitiesOf(t, executeTemplateSource(t, source, address)))
}

func TestMultiProtocolResultRequestIdentity(t *testing.T) {
	server := newOKServer(t)
	address := startLineServer(t, "pong")
	source := fmt.Sprintf(`id: request-identity-multi
info:
  name: Request identity multi protocol
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/web"
    matchers:
      - type: word
        words:
          - ok
tcp:
  - host:
      - "%s"
    inputs:
      - data: "ping\r\n"
    read-size: 8
    matchers:
      - type: word
        words:
          - pong
`, address)

	results := executeTemplateSource(t, source, server.URL)

	got := map[string]int{}
	for _, result := range results {
		got[result.RequestID] = result.RequestProbeIndex
	}
	require.Equal(t, map[string]int{"http_1": 1, "tcp_1": 1}, got)
	for _, result := range results {
		require.NotEmpty(t, result.RequestProbeID)
	}
}

func probeIDsByMatchedPath(t *testing.T, results []*output.ResultEvent) map[string]string {
	t.Helper()
	identities := make(map[string]string)
	for _, result := range results {
		parsed, err := url.Parse(result.Matched)
		require.NoError(t, err)
		if previous := identities[parsed.Path]; previous != "" {
			require.Equal(t, previous, result.RequestProbeID)
		}
		identities[parsed.Path] = result.RequestProbeID
		requireStructuralRequestProbeID(t, result.Type, result.RequestProbeID)
	}
	return identities
}

type memberIdentity struct {
	templateID string
	requestID  string
	probeIndex int
	path       string
}

func executeClusteredTemplateSources(t *testing.T, input string, sources ...string) []*output.ResultEvent {
	t.Helper()
	testutils.Init(testutils.DefaultOptions)
	parsed := make([]*Template, 0, len(sources))
	for _, source := range sources {
		executor := testutils.NewMockExecuterOptions(testutils.DefaultOptions, nil)
		t.Cleanup(executor.RateLimiter.Stop)
		template, err := ParseTemplateFromReader(strings.NewReader(source), nil, executor)
		require.NoError(t, err)
		parsed = append(parsed, template)
	}

	clusterOptions := testutils.NewMockExecuterOptions(testutils.DefaultOptions, nil)
	t.Cleanup(clusterOptions.RateLimiter.Stop)
	clustered, clusteredCount, _ := ClusterTemplates(parsed, clusterOptions)
	require.Len(t, clustered, 1, "sources must share one cluster")
	require.Equal(t, len(sources), clusteredCount)
	require.IsType(t, &ClusterExecuter{}, clustered[0].Executer)

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), input))
	ctx.OnResult = func(*output.InternalWrappedEvent) {}
	results, err := clustered[0].Executer.ExecuteWithResults(ctx)
	require.NoError(t, err)
	return results
}

func memberIdentitiesOf(results []*output.ResultEvent) []memberIdentity {
	identities := make([]memberIdentity, 0, len(results))
	for _, result := range results {
		identity := memberIdentity{templateID: result.TemplateID, requestID: result.RequestID, probeIndex: result.RequestProbeIndex}
		if parsed, err := urlutil.Parse(result.Matched); err == nil {
			identity.path = parsed.Path
		}
		identities = append(identities, identity)
	}
	sort.Slice(identities, func(i, j int) bool {
		a, b := identities[i], identities[j]
		if a.templateID != b.templateID {
			return a.templateID < b.templateID
		}
		return a.probeIndex < b.probeIndex
	})
	return identities
}

func TestClusteredResultsKeepMemberRequestIdentity(t *testing.T) {
	server := newOKServer(t)
	const explicitID = `id: member-identity-explicit
info:
  name: Member identity explicit
  author: test
  severity: info
http:
  - id: probe
    method: GET
    path:
      - "{{BaseURL}}/x"
      - "{{BaseURL}}/y"
    matchers:
      - type: word
        words:
          - ok
`
	const positional = `id: member-identity-positional
info:
  name: Member identity positional
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
      - "{{BaseURL}}/y"
    matchers:
      - type: word
        words:
          - ok
`
	want := []memberIdentity{
		{templateID: "member-identity-explicit", requestID: "probe", probeIndex: 1, path: "/x"},
		{templateID: "member-identity-explicit", requestID: "probe", probeIndex: 2, path: "/y"},
		{templateID: "member-identity-positional", requestID: "http_1", probeIndex: 1, path: "/x"},
		{templateID: "member-identity-positional", requestID: "http_1", probeIndex: 2, path: "/y"},
	}

	first := executeClusteredTemplateSources(t, server.URL, explicitID, positional)
	second := executeClusteredTemplateSources(t, server.URL, explicitID, positional)

	require.Equal(t, want, memberIdentitiesOf(first), "each member keeps its own request identity inside the cluster")
	require.Equal(t, memberIdentitiesOf(first), memberIdentitiesOf(second), "clustered identity must be stable across runs")
	probeIDs := func(results []*output.ResultEvent) map[string]string {
		identities := make(map[string]string, len(results))
		for _, result := range results {
			parsed, err := urlutil.Parse(result.Matched)
			require.NoError(t, err)
			identities[result.TemplateID+"|"+parsed.Path] = result.RequestProbeID
		}
		return identities
	}
	firstProbeIDs := probeIDs(first)
	require.Equal(t, firstProbeIDs, probeIDs(second))
	require.NotEqual(t, firstProbeIDs["member-identity-explicit|/x"], firstProbeIDs["member-identity-explicit|/y"])
	require.NotEqual(t, firstProbeIDs["member-identity-explicit|/x"], firstProbeIDs["member-identity-positional|/x"])

	for _, result := range first {
		encoded, err := json.Marshal(result)
		require.NoError(t, err)
		require.Contains(t, string(encoded), `"template-id":"`+result.TemplateID+`"`)
		require.Contains(t, string(encoded), `"request-id":"`+result.RequestID+`"`)
		require.Contains(t, string(encoded), `"request-block-id":"`+result.RequestBlockID+`"`)
		require.Contains(t, string(encoded), `"request-probe-id":"`+result.RequestProbeID+`"`)
		requireStructuralRequestProbeID(t, "http", result.RequestProbeID)
		require.NotContains(t, string(encoded), `"template-id":"cluster-`, "cluster id must not leak into member results")
		switch result.TemplateID {
		case "member-identity-explicit":
			require.Equal(t, "v1:http:explicit:probe", result.RequestBlockID)
		case "member-identity-positional":
			requireStructuralRequestBlockID(t, "http", result.RequestBlockID)
		}
	}
}

func executeOfflineTemplateSource(t *testing.T, source, rawResponse string) []*output.ResultEvent {
	t.Helper()
	testutils.Init(testutils.DefaultOptions)
	options := testutils.DefaultOptions.Copy()
	options.OfflineHTTP = true
	executor := testutils.NewMockExecuterOptions(options, nil)
	t.Cleanup(executor.RateLimiter.Stop)

	template, err := ParseTemplateFromReader(strings.NewReader(source), nil, executor)
	require.NoError(t, err)

	parsedURL, err := urlutil.ParseAbsoluteURL("http://offline.test/index", false)
	require.NoError(t, err)
	input := contextargs.NewWithInput(context.Background(), parsedURL.String())
	input.MetaInput.ReqResp = &types.RequestResponse{URL: *parsedURL, Response: &types.HttpResponse{Raw: rawResponse}}

	ctx := scan.NewScanContext(context.Background(), input)
	ctx.OnResult = func(*output.InternalWrappedEvent) {}
	results, err := template.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err)
	return results
}

func TestOfflineHTTPResultsKeepRequestIdentity(t *testing.T) {
	const source = `id: offline-identity
info:
  name: Offline identity
  author: test
  severity: info
http:
  - id: home
    method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - hello
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - hello
`
	const rawResponse = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"

	results := executeOfflineTemplateSource(t, source, rawResponse)

	got := make([]string, 0, len(results))
	for _, result := range results {
		require.Equal(t, "offline-identity", result.TemplateID)
		require.Zero(t, result.RequestProbeIndex, "offline matching replays no template probe")
		require.Empty(t, result.RequestProbeID, "offline matching replays no template probe")
		encoded, err := json.Marshal(result)
		require.NoError(t, err)
		require.Contains(t, string(encoded), `"request-id":"`+result.RequestID+`"`)
		require.NotContains(t, string(encoded), "request-probe-index", "unset probe index must stay out of legacy-shaped output")
		require.NotContains(t, string(encoded), "request-probe-id", "unset probe identity must stay out of legacy-shaped output")
		got = append(got, result.RequestID)
		if result.RequestID == "home" {
			require.Equal(t, "v1:http:explicit:home", result.RequestBlockID)
		} else {
			requireStructuralRequestBlockID(t, "http", result.RequestBlockID)
		}
	}
	sort.Strings(got)
	require.Equal(t, []string{"home", "http_2"}, got)
}

func TestRawRequestsSharingRequestLineHaveStableProbeIdentity(t *testing.T) {
	server := newOKServer(t)
	const source = `id: raw-identity
info:
  name: Raw identity
  author: test
  severity: info
http:
  - raw:
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        user=admin&pass=admin
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        user=admin&pass=password
    matchers:
      - type: word
        words:
          - ok
`
	testutils.Init(testutils.DefaultOptions)
	executor := testutils.NewMockExecuterOptions(testutils.DefaultOptions, nil)
	executor.ExportReqURLPattern = true
	t.Cleanup(executor.RateLimiter.Stop)
	template, err := ParseTemplateFromReader(strings.NewReader(source), nil, executor)
	require.NoError(t, err)

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
	ctx.OnResult = func(*output.InternalWrappedEvent) {}
	results, err := template.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err)
	require.Len(t, results, 2)

	require.Equal(t, "/login", results[0].ReqURLPattern)
	require.Equal(t, results[0].ReqURLPattern, results[1].ReqURLPattern, "url pattern cannot tell the raw probes apart")
	require.Equal(t, results[0].Matched, results[1].Matched, "matched url cannot tell the raw probes apart")
	probes := []int{results[0].RequestProbeIndex, results[1].RequestProbeIndex}
	sort.Ints(probes)
	require.Equal(t, []int{1, 2}, probes)
	require.NotEqual(t, results[0].RequestProbeID, results[1].RequestProbeID, "the full raw probe definition must separate requests sharing a URL")
	for _, result := range results {
		require.Equal(t, "http_1", result.RequestID)
		requireStructuralRequestProbeID(t, "http", result.RequestProbeID)
	}
}

func TestGlobalMatcherResultsKeepOriginatingProbeIndex(t *testing.T) {
	server := newOKServer(t)
	const globalSource = `id: global-identity
info:
  name: Global identity
  author: test
  severity: info
http:
  - id: passive
    global-matchers: true
    matchers:
      - type: word
        words:
          - ok
`
	const source = `id: global-identity-origin
info:
  name: Global identity origin
  author: test
  severity: info
http:
  - raw:
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        user=admin&pass=admin
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        user=admin&pass=password
`
	testutils.Init(testutils.DefaultOptions)
	executor := testutils.NewMockExecuterOptions(testutils.DefaultOptions, nil)
	executor.GlobalMatchers = globalmatchers.New()
	executor.ExportReqURLPattern = true
	t.Cleanup(executor.RateLimiter.Stop)

	globalTemplate, err := ParseTemplateFromReader(strings.NewReader(globalSource), nil, executor)
	require.NoError(t, err)
	executor.GlobalMatchers.AddOperator(&globalmatchers.Item{
		TemplateID:   globalTemplate.ID,
		TemplateInfo: globalTemplate.Info,
		Operators:    globalTemplate.RequestsHTTP[0].GetCompiledOperators(),
	})

	template, err := ParseTemplateFromReader(strings.NewReader(source), nil, executor)
	require.NoError(t, err)
	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
	ctx.OnResult = func(*output.InternalWrappedEvent) {}
	results, err := template.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err)
	require.Len(t, results, 2)

	probes := []int{results[0].RequestProbeIndex, results[1].RequestProbeIndex}
	sort.Ints(probes)
	require.Equal(t, []int{1, 2}, probes)
	probeIDs := []string{results[0].RequestProbeID, results[1].RequestProbeID}
	require.NotEqual(t, probeIDs[0], probeIDs[1])
	for _, result := range results {
		require.Equal(t, "global-identity", result.TemplateID)
		require.Equal(t, "passive", result.RequestID)
		require.Equal(t, "v1:http:explicit:passive", result.RequestBlockID)
		require.True(t, result.GlobalMatchers)
		require.Equal(t, "/login", result.ReqURLPattern)
		requireStructuralRequestProbeID(t, "http", result.RequestProbeID)
	}
}
