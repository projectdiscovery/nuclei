package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// The numbered parts of a request that follows redirects must describe the
// final response, the answer the scan got for the request. The response chain
// is walked from the final response back through the redirects, and every hop
// used to overwrite status_code_1 & co, so the parts ended up holding the
// earliest redirect instead of the final response.
//
//nolint:paralleltest // testutils.Init state is shared
func TestRequestConditionRecordsFinalRedirectResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("one"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("two"))
		}
	}))
	t.Cleanup(server.Close)

	//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
	request := &httpprotocol.Request{
		ID:        "req-condition-redirect",
		Path:      []string{"{{BaseURL}}/first", "{{BaseURL}}/second"},
		Redirects: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
				// only the second request's event carries "two" in its body,
				// so the match can only come from the recorded history
				DSL: []string{"status_code_1 == 200 && contains(body, 'two')"},
			}},
		},
	}
	compileWithCache(t, request, newDownHostErrorsCache(false))

	var matched atomic.Int32

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), server.URL),
		make(output.InternalEvent), make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched.Add(1)
			}
		})
	require.NoError(t, err)
	require.Equal(t, int32(1), matched.Load(), "status_code_1 must come from the final response of the first request, not its 302")
}
