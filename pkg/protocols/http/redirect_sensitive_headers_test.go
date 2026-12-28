package http_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// Headers supplied with -H and by a secrets file belong to the target they
// were configured for; a redirect to another host must not receive them.
//
//nolint:paralleltest // testutils.Init state is shared
func TestRedirectDoesNotForwardCustomOrSecretHeadersToAnotherHost(t *testing.T) {
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	var mu sync.Mutex
	seen := http.Header{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" {
			http.Redirect(w, r, "http://127.0.0.2:"+port+"/landed", http.StatusFound)
			return
		}
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
		_, _ = fmt.Fprint(w, "landed")
	}))
	server.Listener = listener
	// Listen on both loopback spellings. macOS only assigns 127.0.0.1 to
	// loopback by default, so the redirect target is 127.0.0.2 on every OS.
	server.Start()
	t.Cleanup(server.Close)

	originURL := "http://127.0.0.1:" + port
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.CustomHeaders = []string{"User-Agent: custom-agent", "X-CLI-Key: from-cli"}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redirect-secret-headers"})
	t.Cleanup(executerOpts.RateLimiter.Stop)

	secretFile := filepath.Join(t.TempDir(), "secrets.yaml")
	secret := fmt.Sprintf("static:\n  - type: Header\n    domains:\n      - 127.0.0.1:%s\n      - localhost:%s\n    headers:\n      - key: X-Secret-Key\n        value: from-secret\n", port, port)
	require.NoError(t, os.WriteFile(secretFile, []byte(secret), 0o600))
	provider, err := authprovider.NewFileAuthProvider(secretFile, nil)
	require.NoError(t, err)
	executerOpts.AuthProvider = provider

	request := &httpprotocol.Request{
		ID:        "redirect-secret-headers",
		Path:      []string{"{{BaseURL}}/go"},
		Redirects: true,
		Headers:   map[string]string{"X-Template-Key": "from-template"},
	}
	require.NoError(t, request.Compile(executerOpts))

	err = request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), originURL),
		make(output.InternalEvent), make(output.InternalEvent),
		func(*output.InternalWrappedEvent) {},
	)
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Empty(t, seen.Get("X-CLI-Key"), "-H header reached the redirect target")
	require.Empty(t, seen.Get("X-Secret-Key"), "secrets-file header reached the redirect target")
	require.Equal(t, "custom-agent", seen.Get("User-Agent"), "a non-secret custom User-Agent must not be replaced by Go's default")
	require.Equal(t, "from-template", seen.Get("X-Template-Key"), "template header must stay on the request")
}
