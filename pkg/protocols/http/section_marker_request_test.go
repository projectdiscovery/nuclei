package http_test

import (
	"context"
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
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// executePathRequest compiles a GET request for path and runs it against server,
// reporting whether the server saw a request and what the executor returned.
func executePathRequest(t *testing.T, path string, serverURL string) (int32, error) {
	t.Helper()

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "section-marker",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "section-marker"},
	})

	request := &httpprotocol.Request{
		Path:   []string{server.URL + path},
		Method: httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPGet},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "body",
				Words: []string{"ok"},
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), serverURL),
		nil,
		nil,
		func(event *output.InternalWrappedEvent) {},
	)

	return hits.Load(), err
}

// TestRequestWithUnresolvedSectionMarkerIsNotSent covers the marker form the
// guard used to miss: a §name§ marker that never resolved must stop the request
// the same way a {{name}} marker does, instead of being sent to the target with
// the marker in the path.
func TestRequestWithUnresolvedSectionMarkerIsNotSent(t *testing.T) {
	hits, _ := executePathRequest(t, "/api/§missing§", "http://127.0.0.1")
	require.Zero(t, hits, "a request carrying an unresolved section marker must not reach the target")
}

// TestRequestWithUnresolvedBraceMarkerIsNotSent is the same case in the brace
// form, which already stopped: it keeps the two forms pinned together.
func TestRequestWithUnresolvedBraceMarkerIsNotSent(t *testing.T) {
	hits, _ := executePathRequest(t, "/api/{{missing}}", "http://127.0.0.1")
	require.Zero(t, hits)
}
