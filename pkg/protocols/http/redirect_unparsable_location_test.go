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
)

// A redirect whose Location net/http cannot parse must reach the matchers as the
// 3xx it is. The client parses the Location itself before any redirect policy
// runs and fails the exchange with an error and no response, so before this the
// host was charged an error for a page it served and nothing was scanned (#9203).
func TestARequestReportsARedirectItCannotParse(t *testing.T) {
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

	// The client retries the failed exchange before the fallback replaces its
	// error, exactly as it does without the fallback, so the server may see the
	// request more than once.
	require.GreaterOrEqual(t, served.Load(), int32(1), "the server saw the request")
	require.Equal(t, int32(1), matched.Load(), "the 302 the server sent has to reach the matcher")
}
