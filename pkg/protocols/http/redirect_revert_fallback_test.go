package http

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
)

// The send that reverts a wrong https correction takes the same fallback: a
// 3xx the plain-http host answers with, whose Location cannot be parsed, still
// reaches the matchers.
func TestARevertedSendReportsARedirectItCannotParse(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.RestrictLocalNetworkAccess = false
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var served atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		writer.Header().Set("Location", `\\127.0.0.1:1/x`)
		writer.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	httpclientpool.GetHTTPToHTTPSPortTracker(options).RecordHTTPToHTTPSPort(server.URL + "/start")

	request := &Request{
		ID:        "unparsable-redirect",
		Method:    HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:      []string{"{{BaseURL}}/start"},
		Redirects: true,
		Operators: operators.Operators{Matchers: []*matchers.Matcher{{
			Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
			DSL:  []string{"status_code == 302"},
		}}},
	}
	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   request.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOptions.RateLimiter = nil
	require.NoError(t, request.Compile(executerOptions))

	var matched atomic.Int32
	require.NoError(t, request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched.Add(1)
			}
		},
	))

	require.Equal(t, int32(1), served.Load(), "the server saw the request once")
	require.Equal(t, int32(1), matched.Load(), "the 302 the server sent has to reach the matcher")
}
