package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// TestHeadlessAuth_HistoryParity runs a redirect chain with a POST body with and
// without an auth provider. The authenticated run pauses each request twice
// (request and response stage), and must still record the same history, once
// per hop, with the POST body intact.
func TestHeadlessAuth_HistoryParity(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("no system chrome/chromium found; skipping headless auth parity e2e")
	}

	opts := &types.Options{AllowLocalFileAccess: true}
	require.NoError(t, protocolstate.Init(opts))

	browser, err := New(&types.Options{ShowBrowser: false, UseInstalledChrome: true})
	require.NoError(t, err)
	defer browser.Close()

	var (
		mu       sync.Mutex
		authSeen []string
		bodies   []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authSeen = append(authSeen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(body))
		}
		mu.Unlock()
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/form", http.StatusFound)
		case "/form":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body><form method="post" action="/submit"><input name="q" value="hello"></form><script>document.forms[0].submit()</script></body></html>`)
		case "/submit":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/done":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body>done</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	run := func(provider authprovider.AuthProvider) []string {
		t.Helper()
		mu.Lock()
		authSeen, bodies = nil, nil
		mu.Unlock()

		instance, err := browser.NewInstance()
		require.NoError(t, err)
		defer func() { _ = instance.Close() }()

		input := contextargs.NewWithInput(context.Background(), server.URL)
		input.CookieJar, err = cookiejar.New(nil)
		require.NoError(t, err)
		actions := []*Action{
			{ActionType: ActionTypeHolder{ActionType: ActionNavigate}, Data: map[string]string{"url": "{{BaseURL}}/start"}},
			{ActionType: ActionTypeHolder{ActionType: ActionWaitLoad}},
		}
		_, page, err := instance.Run(input, actions, nil, &Options{
			Timeout:      30 * time.Second,
			Options:      opts,
			AuthProvider: provider,
		})
		require.NoError(t, err)
		defer page.Close()

		require.Eventually(t, func() bool {
			return strings.Contains(page.DumpHistory(), "/done")
		}, 10*time.Second, 100*time.Millisecond, "redirect chain did not reach /done")

		page.mutex.RLock()
		defer page.mutex.RUnlock()
		hops := make([]string, 0, len(page.History))
		for _, h := range page.History {
			reqLine, rest, _ := strings.Cut(h.RawRequest, "\n")
			hop := strings.TrimSuffix(reqLine, " HTTP/1.1")
			if strings.HasPrefix(hop, http.MethodPost) {
				_, body, _ := strings.Cut(rest, "\n\n")
				hop += " " + strings.TrimSpace(body)
			}
			if strings.Contains(hop, "favicon.ico") {
				continue
			}
			hops = append(hops, hop)
		}
		return hops
	}

	plain := run(nil)
	provider := &mockAuthProvider{strategies: []authx.AuthStrategy{
		authx.NewHeadersAuthStrategy(&authx.Secret{Headers: []authx.KV{{Key: "Authorization", Value: "Bearer secret"}}}),
	}}
	authenticated := run(provider)

	require.Equal(t, []string{
		"GET " + server.URL + "/start",
		"GET " + server.URL + "/form",
		"POST " + server.URL + "/submit q=hello",
		"GET " + server.URL + "/done",
	}, plain)
	require.Equal(t, plain, authenticated)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"q=hello"}, bodies)
	for _, seen := range authSeen {
		if strings.Contains(seen, "favicon.ico") {
			continue
		}
		require.True(t, strings.HasSuffix(seen, " Bearer secret"), "auth header missing on %q", seen)
	}
}
