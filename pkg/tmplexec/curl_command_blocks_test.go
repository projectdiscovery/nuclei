package tmplexec

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// TestKeepCurlCommandsSeesAReaderInAnotherProtocol pins the template-wide scan:
// a block of any protocol that reads the part makes the HTTP block build the
// command, and a template that reads no command stays lazy.
func TestKeepCurlCommandsSeesAReaderInAnotherProtocol(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "curl-cross-protocol"})

	newHTTP := func() *http.Request {
		return &http.Request{
			ID:     "first",
			Method: http.HTTPMethodTypeHolder{MethodType: http.HTTPGet},
			Path:   []string{"{{BaseURL}}/first"},
		}
	}
	// A DNS block that reads the earlier HTTP block's command.
	dnsReader := &dns.Request{
		ID:   "second",
		Name: "{{FQDN}}",
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Part:  "first_curl-command",
			Words: []string{"X-First: one"},
		}}},
	}

	httpRequest := newHTTP()
	executer := &TemplateExecuter{
		requests: []protocols.Request{httpRequest, dnsReader},
		options:  execOpts,
	}
	require.True(t, executer.readsCurlCommand())
	executer.keepCurlCommands()
	require.True(t, httpRequest.CurlCommandRequired(),
		"a DNS block reading first_curl-command makes the HTTP block build it")

	lazy := newHTTP()
	lazyExecuter := &TemplateExecuter{requests: []protocols.Request{lazy}, options: execOpts}
	require.False(t, lazyExecuter.readsCurlCommand())
	lazyExecuter.keepCurlCommands()
	require.False(t, lazy.CurlCommandRequired(), "a template that reads no command stays lazy")
}
