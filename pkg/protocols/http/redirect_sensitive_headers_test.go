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
	// The redirect target is the IPv6 loopback: a different hostname from the
	// origin's 127.0.0.1, and a literal address every runner resolves without a
	// hosts entry. 127.0.0.2 is not reachable on macOS, and localhost is not a
	// drop-in on the Windows runner.
	destListener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback to use as the redirect target: %v", err)
	}
	destAddr := destListener.Addr().String()
	_, port, err := net.SplitHostPort(destAddr)
	require.NoError(t, err)

	var mu sync.Mutex
	seen := http.Header{}
	dest := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
		_, _ = fmt.Fprint(w, "landed")
	}))
	dest.Listener = destListener
	dest.Start()
	t.Cleanup(dest.Close)

	originSeen := http.Header{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		originSeen = r.Header.Clone()
		mu.Unlock()
		http.Redirect(w, r, "http://"+destAddr+"/landed", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	originURL := origin.URL
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.CustomHeaders = []string{"User-Agent: custom-agent", "X-CLI-Key: from-cli"}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "redirect-secret-headers"})
	t.Cleanup(executerOpts.RateLimiter.Stop)

	secretFile := filepath.Join(t.TempDir(), "secrets.yaml")
	secret := fmt.Sprintf("static:\n  - type: Header\n    domains:\n      - 127.0.0.1:%s\n      - 127.0.0.1\n    headers:\n      - key: X-Secret-Key\n        value: from-secret\n", port)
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
	require.Equal(t, "from-cli", originSeen.Get("X-CLI-Key"), "origin did not receive the -H header")
	require.Equal(t, "from-secret", originSeen.Get("X-Secret-Key"), "origin did not receive the secrets-file header")
	require.Empty(t, seen.Get("X-CLI-Key"), "-H header reached the redirect target")
	require.Empty(t, seen.Get("X-Secret-Key"), "secrets-file header reached the redirect target")
	require.Equal(t, "custom-agent", seen.Get("User-Agent"), "a non-secret custom User-Agent must not be replaced by Go's default")
	require.Equal(t, "from-template", seen.Get("X-Template-Key"), "template header must stay on the request")
}
