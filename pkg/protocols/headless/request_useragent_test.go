package headless

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/userAgent"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// pageRequest is one request the server served: the path says which template it
// belongs to, the user agent is what that template sent.
type pageRequest struct {
	path      string
	userAgent string
}

// userAgentServer records the User-Agent of every page request it serves. Chrome
// also asks for /favicon.ico after a navigation, and that request carries no
// template's user agent, so it is left out: a stray entry in the queue would
// otherwise be read as the next template's request.
func userAgentServer(t *testing.T) (*httptest.Server, chan pageRequest) {
	t.Helper()

	seen := make(chan pageRequest, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/favicon.ico" {
			seen <- pageRequest{path: r.URL.Path, userAgent: r.UserAgent()}
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	t.Cleanup(server.Close)
	return server, seen
}

// userAgentFor returns the user agent the template navigating to path sent,
// skipping any other request that arrived in between.
func userAgentFor(t *testing.T, seen chan pageRequest, path string) string {
	t.Helper()

	timeout := time.After(30 * time.Second)
	for {
		select {
		case request := <-seen:
			if request.path == path {
				return request.userAgent
			}
		case <-timeout:
			t.Fatalf("no request for %s", path)
			return ""
		}
	}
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

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Custom}, "agent-a"), server.URL+"/first")
	require.Equal(t, "agent-a", userAgentFor(t, seen, "/first"))

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Custom}, "agent-b"), server.URL+"/second")
	require.Equal(t, "agent-b", userAgentFor(t, seen, "/second"), "the second template ran with the first template's user agent")

	// a template with the default setting names no user agent of its own, so
	// with no -H and no random template seeding the browser the page keeps the
	// browser's own agent
	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Default}, ""), server.URL+"/default")
	defaultAgent := userAgentFor(t, seen, "/default")
	require.NotEqual(t, "agent-a", defaultAgent, "the default template inherited the previous user agent")
	require.NotEqual(t, "agent-b", defaultAgent, "the default template inherited the previous user agent")
	require.True(t, strings.Contains(defaultAgent, "Chrome") || strings.Contains(defaultAgent, "chrome"), "expected the browser's own user agent, got %q", defaultAgent)

	// a template that turns the user agent off sends the empty agent it asks
	// for, not the one of a template that ran before it
	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Off}, ""), server.URL+"/off")
	require.NotContains(t, []string{"agent-a", "agent-b"}, userAgentFor(t, seen, "/off"), "the off template inherited a previous user agent")
}

// A template with the default setting names no agent of its own, so it keeps
// the browser's own agent even after a template with no user_agent has run.
func TestHeadlessDefaultUserAgentAfterRandom(t *testing.T) {
	server, seen := userAgentServer(t)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.PageTimeout = 10
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	browser, err := engine.New(options)
	require.NoError(t, err)
	t.Cleanup(browser.Close)

	random := headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Random}, "")
	runHeadless(t, random, server.URL+"/random")
	require.Equal(t, random.compiledUserAgent, userAgentFor(t, seen, "/random"))

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Default}, ""), server.URL+"/default")
	defaultAgent := userAgentFor(t, seen, "/default")
	require.NotEqual(t, random.compiledUserAgent, defaultAgent, "the default template inherited the random agent")
	require.True(t, strings.Contains(defaultAgent, "Chrome") || strings.Contains(defaultAgent, "chrome"), "expected the browser's own user agent, got %q", defaultAgent)
}

// Two templates with no user_agent run at once each send their own agent and
// leave the shared browser value empty, so no request writes it concurrently.
func TestHeadlessRandomUserAgentsConcurrent(t *testing.T) {
	server, seen := userAgentServer(t)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.PageTimeout = 10
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	browser, err := engine.New(options)
	require.NoError(t, err)
	t.Cleanup(browser.Close)

	first := headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Random}, "")
	second := headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Random}, "")
	first.compiledUserAgent = "agent-random-one"
	second.compiledUserAgent = "agent-random-two"

	start := make(chan struct{})
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	for _, run := range []struct {
		request *Request
		target  string
	}{
		{first, server.URL + "/random-one"},
		{second, server.URL + "/random-two"},
	} {
		wg.Add(1)
		go func(run struct {
			request *Request
			target  string
		}) {
			defer wg.Done()
			<-start
			errCh <- run.request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), run.target), nil, nil, func(*output.InternalWrappedEvent) {})
		}(run)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	got := make(map[string]string, 2)
	timeout := time.After(30 * time.Second)
	for len(got) < 2 {
		select {
		case request := <-seen:
			if request.path == "/random-one" || request.path == "/random-two" {
				got[request.path] = request.userAgent
			}
		case <-timeout:
			t.Fatalf("no requests for both templates, got %v", got)
		}
	}
	require.Equal(t, "agent-random-one", got["/random-one"])
	require.Equal(t, "agent-random-two", got["/random-two"])
	require.Empty(t, browser.UserAgent(), "a template without user_agent wrote the shared browser value")
}

// A user agent set with -H is the scan's decision for every request, so it wins
// over a template's own, as it does in the http and websocket protocols.
func TestHeadlessUserAgentFromHeaderWinsOverTemplate(t *testing.T) {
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

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Default}, ""), server.URL+"/global-default")
	require.Equal(t, "global-agent", userAgentFor(t, seen, "/global-default"), "the -H user agent must be the default")

	runHeadless(t, headlessRequest(t, browser, options, userAgent.UserAgentHolder{Value: userAgent.Custom}, "agent-c"), server.URL+"/template-override")
	require.Equal(t, "global-agent", userAgentFor(t, seen, "/template-override"), "a user agent set with -H must win over the template's own")
}

// The matrix a reviewer checks before trusting this change: a template that
// names a user agent uses it, and a template that names none keeps whatever the
// scan was started with.
func TestHeadlessUserAgentMatrix(t *testing.T) {
	tests := []struct {
		name          string
		holder        userAgent.UserAgentHolder
		custom        string
		customHeaders []string
		want          string
		wantBrowser   bool
	}{
		{
			// no user_agent in the template and no -H: the template seeds the
			// shared browser with its own compiled agent, as it always has
			name:        "no template agent, no -H",
			holder:      userAgent.UserAgentHolder{Value: userAgent.Random},
			wantBrowser: true,
		},
		{
			name:          "no template agent, -H default",
			holder:        userAgent.UserAgentHolder{Value: userAgent.Random},
			customHeaders: []string{"User-Agent: cli-agent"},
			want:          "cli-agent",
		},
		{
			name:   "template agent, no -H",
			holder: userAgent.UserAgentHolder{Value: userAgent.Custom},
			custom: "template-agent",
			want:   "template-agent",
		},
		{
			// -H outranks the template's own agent, as in http and websocket
			name:          "template agent, -H wins",
			holder:        userAgent.UserAgentHolder{Value: userAgent.Custom},
			custom:        "template-agent",
			customHeaders: []string{"User-Agent: cli-agent"},
			want:          "cli-agent",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, seen := userAgentServer(t)

			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			options.PageTimeout = 10
			options.CustomHeaders = test.customHeaders
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			browser, err := engine.New(options)
			require.NoError(t, err)
			t.Cleanup(browser.Close)

			request := headlessRequest(t, browser, options, test.holder, test.custom)
			runHeadless(t, request, server.URL+"/matrix")

			got := userAgentFor(t, seen, "/matrix")
			if test.wantBrowser {
				require.Equal(t, request.compiledUserAgent, got, "a template that names no agent seeds the browser with its own")
				return
			}
			require.Equal(t, test.want, got)
		})
	}
}
