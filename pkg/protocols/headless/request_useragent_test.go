package headless

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/userAgent"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// userAgentServer records the User-Agent of every page request it serves.
func userAgentServer(t *testing.T) (*httptest.Server, chan string) {
	t.Helper()

	seen := make(chan string, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.UserAgent()
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	t.Cleanup(server.Close)
	return server, seen
}

// headlessRequest builds one navigate-and-wait headless request with the given
// user agent setting.
func headlessRequest(t *testing.T, browser *engine.Browser, options *types.Options, holder userAgent.UserAgentHolder, custom string) *Request {
	t.Helper()

	request := &Request{
		ID:              "user-agent-ws",
		Steps:           []*engine.Action{{ActionType: engine.ActionTypeHolder{ActionType: engine.ActionNavigate}, Data: map[string]string{"url": "{{BaseURL}}"}}},
		UserAgent:       holder,
		CustomUserAgent: custom,
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "user-agent"})
	executerOpts.Browser = browser
	require.NoError(t, request.Compile(executerOpts))
	return request
}

func runHeadless(t *testing.T, request *Request, target string) {
	t.Helper()

	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), target), nil, nil, func(*output.InternalWrappedEvent) {})
	require.NoError(t, err)
}

// A template's user_agent belongs to that template. The browser is shared by
// the whole scan, so the first template to name one must not decide the user
// agent of every template that runs after it.
func TestHeadlessUserAgentIsPerTemplate(t *testing.T) {
	server, seen := userAgentServer(t)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.PageTimeout = 10
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	browser, err := engine.New(options)
	require.NoError(t, err)
	t.Cleanup(browser.Close)

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Custom}, "agent-a"), server.URL)
	require.Equal(t, "agent-a", <-seen)

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Custom}, "agent-b"), server.URL)
	require.Equal(t, "agent-b", <-seen, "the second template ran with the first template's user agent")

	// a template that names no user agent keeps the browser default, not the
	// previous template's
	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Default}, ""), server.URL)
	defaultAgent := <-seen
	require.NotEqual(t, "agent-a", defaultAgent, "the default template inherited the previous user agent")
	require.NotEqual(t, "agent-b", defaultAgent, "the default template inherited the previous user agent")
	require.True(t, strings.Contains(defaultAgent, "Chrome") || strings.Contains(defaultAgent, "chrome"), "expected the browser's own user agent, got %q", defaultAgent)

	// and a template that turns the user agent off must not inherit one either
	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Off}, ""), server.URL)
	require.NotContains(t, []string{"agent-a", "agent-b"}, <-seen, "the off template inherited a previous user agent")
}

// The user agent set with -H is the scan's default, and a template that names
// its own still wins for its own requests.
func TestHeadlessUserAgentGlobalDefaultIsOverriddenByTemplate(t *testing.T) {
	server, seen := userAgentServer(t)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.PageTimeout = 10
	options.CustomHeaders = []string{"User-Agent: global-agent"}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	browser, err := engine.New(options)
	require.NoError(t, err)
	t.Cleanup(browser.Close)

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Default}, ""), server.URL)
	require.Equal(t, "global-agent", <-seen, "the -H user agent must be the default")

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Custom}, "agent-c"), server.URL)
	require.Equal(t, "agent-c", <-seen, "a template's own user agent must win over the -H default")
}
