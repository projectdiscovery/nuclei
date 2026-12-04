package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/projectfile"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

type countingInspector struct{ calls atomic.Int32 }

func (c *countingInspector) Apply(*http.Request)              {}
func (c *countingInspector) ApplyOnRR(*retryablehttp.Request) {}
func (c *countingInspector) OnResponse(int, uint64) bool {
	c.calls.Add(1)
	return false
}

type inspectorAuthProvider struct{ strategy authx.AuthStrategy }

func (p *inspectorAuthProvider) LookupAddr(string) []authx.AuthStrategy { return nil }
func (p *inspectorAuthProvider) LookupURL(*url.URL) []authx.AuthStrategy {
	return []authx.AuthStrategy{p.strategy}
}
func (p *inspectorAuthProvider) LookupURLX(*urlutil.URL) []authx.AuthStrategy {
	return []authx.AuthStrategy{p.strategy}
}
func (p *inspectorAuthProvider) GetTemplatePaths() []string { return nil }
func (p *inspectorAuthProvider) PreFetchSecrets() error     { return nil }
func (p *inspectorAuthProvider) Close()                     {}

// A response replayed from the -project cache was not produced by the current
// session, so it must not be reported to the auth provider as session expiry.
func TestProjectCachedResponseDoesNotNotifyAuth(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts.Close()

	project, err := projectfile.New(&projectfile.Options{Path: t.TempDir(), Cleanup: true})
	require.NoError(t, err)
	defer project.Close()

	inspector := &countingInspector{}
	execute := func() {
		options := testutils.DefaultOptions
		testutils.Init(options)
		request := &Request{ID: "auth-cache", Path: []string{"{{BaseURL}}"}}
		executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "auth-cache",
			Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
		})
		executerOpts.ProjectFile = project
		executerOpts.AuthProvider = &inspectorAuthProvider{strategy: inspector}
		require.NoError(t, request.Compile(executerOpts))
		err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), ts.URL), output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})
		require.NoError(t, err)
	}

	execute()
	require.EqualValues(t, 1, hits.Load())
	require.EqualValues(t, 1, inspector.calls.Load(), "a network response is reported")

	execute()
	require.EqualValues(t, 1, hits.Load(), "the second request is served from the project cache")
	require.EqualValues(t, 1, inspector.calls.Load(), "a cached response is not reported")
}
