package httpclientpool

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/stretchr/testify/require"
)

func TestStripRedirectSensitiveHeadersHostScope(t *testing.T) {
	tests := []struct {
		name      string
		initial   string
		dest      string
		wantKey   bool
		wantOther bool
	}{
		{name: "same host", initial: "https://example.com/start", dest: "https://example.com/next", wantKey: true, wantOther: true},
		{name: "same host with port", initial: "https://example.com/start", dest: "https://example.com:8443/next", wantKey: true, wantOther: true},
		{name: "subdomain", initial: "https://example.com/start", dest: "https://api.example.com/next", wantKey: true, wantOther: true},
		{name: "nested subdomain", initial: "https://example.com/start", dest: "https://v2.api.example.com/next", wantKey: true, wantOther: true},
		{name: "case insensitive host", initial: "https://example.com/start", dest: "https://API.EXAMPLE.COM/next", wantKey: true, wantOther: true},
		{name: "other host", initial: "https://example.com/start", dest: "https://other.example/next", wantKey: false, wantOther: true},
		{name: "lookalike suffix", initial: "https://example.com/start", dest: "https://notexample.com/next", wantKey: false, wantOther: true},
		{name: "parent host is not a subdomain", initial: "https://api.example.com/start", dest: "https://example.com/next", wantKey: false, wantOther: true},
		{name: "ipv6 different port keeps host", initial: "https://[2001:db8::1]/start", dest: "https://[2001:db8::1]:8443/next", wantKey: true, wantOther: true},
		{name: "different ip", initial: "https://127.0.0.1/start", dest: "https://127.0.0.2/next", wantKey: false, wantOther: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			initialReq, err := http.NewRequest(http.MethodGet, tt.initial, nil)
			require.NoError(t, err)
			destReq, err := http.NewRequest(http.MethodGet, tt.dest, nil)
			require.NoError(t, err)
			ctx := WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{"x-api-key": {}})
			destReq = destReq.WithContext(ctx)
			destReq.Header.Set("X-API-Key", "secret")
			destReq.Header.Set("X-Template", "keep")

			stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

			require.Equal(t, tt.wantKey, destReq.Header.Get("X-API-Key") != "")
			require.Equal(t, tt.wantOther, destReq.Header.Get("X-Template") != "")
		})
	}
}

func TestStripRedirectSensitiveHeadersCaseVariantsAndHost(t *testing.T) {
	initialReq, err := http.NewRequest(http.MethodGet, "https://example.com/start", nil)
	require.NoError(t, err)
	destReq, err := http.NewRequest(http.MethodGet, "https://other.example/next", nil)
	require.NoError(t, err)
	destReq = destReq.WithContext(WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{
		"host":     {},
		"x-custom": {},
	}))
	destReq.Host = "example.com"
	destReq.Header["x-api-key"] = []string{"unmarked"} //nolint:staticcheck // test intentionally uses a noncanonical key
	destReq.Header["x-custom"] = []string{"marked"}    //nolint:staticcheck // test intentionally uses a noncanonical key

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	require.Empty(t, destReq.Host, "a user-supplied Host override must not follow the redirect")
	require.Equal(t, []string{"unmarked"}, destReq.Header["x-api-key"])                            //nolint:staticcheck // test intentionally uses a noncanonical key
	require.Empty(t, destReq.Header["x-custom"], "marked header names match regardless of casing") //nolint:staticcheck // test intentionally uses a noncanonical key
}

func TestStripRedirectSensitiveHeadersUsesTheInitialRequestHost(t *testing.T) {
	initialReq, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/start", nil)
	require.NoError(t, err)
	initialReq.Host = "localhost"
	destReq, err := http.NewRequest(http.MethodGet, "http://localhost/next", nil)
	require.NoError(t, err)
	destReq = destReq.WithContext(WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{"x-api-key": {}}))
	destReq.Header.Set("X-API-Key", "secret")

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	require.Equal(t, "secret", destReq.Header.Get("X-API-Key"), "a custom Host on the initial request defines the host whose credentials may follow")
}

func TestRedirectKeepsCredentialsForAnAuthorizedHost(t *testing.T) {
	var received atomic.Value
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Store(r.Header.Get("X-Secret-Key"))
		_, _ = io.WriteString(w, "ok")
	}))
	target.Listener = listener
	target.Start()
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()

	secretFile := filepath.Join(t.TempDir(), "secrets.yaml")
	secret := "static:\n  - type: Header\n    domains:\n      - " + target.Listener.Addr().String() + "\n    headers:\n      - key: X-Secret-Key\n        value: from-secret\n"
	require.NoError(t, os.WriteFile(secretFile, []byte(secret), 0o600))
	provider, err := authprovider.NewFileAuthProvider(secretFile, nil)
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, origin.URL, nil)
	require.NoError(t, err)
	ctx := WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{"x-secret-key": {}})
	req = req.WithContext(WithRedirectAuthProvider(ctx, provider))
	req.Header.Set("X-Secret-Key", "from-secret")
	client := &http.Client{CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "from-secret", received.Load(), "the redirect host is named in the same secret's domains list")
}

func TestRedirectSensitiveHeadersInHTTPClient(t *testing.T) {
	var targetAPIKey, targetTemplate, originKey atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetAPIKey.Store(r.Header.Get("X-API-Key"))
		targetTemplate.Store(r.Header.Get("X-Template"))
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originKey.Store(r.Header.Get("X-API-Key"))
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "http://origin.test/same-ok", http.StatusFound)
			return
		}
		http.Redirect(w, r, "http://target.test/landed", http.StatusFound)
	}))
	defer origin.Close()

	originAddr := origin.Listener.Addr().String()
	targetAddr := target.Listener.Addr().String()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		switch host {
		case "origin.test", "sub.origin.test":
			return (&net.Dialer{}).DialContext(ctx, network, originAddr)
		case "target.test":
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10),
	}

	send := func(path string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, "http://origin.test"+path, nil)
		require.NoError(t, err)
		req = req.WithContext(WithRedirectSensitiveHeaders(req.Context(), map[string]struct{}{"x-api-key": {}}))
		req.Header.Set("X-API-Key", "secret")
		req.Header.Set("X-Template", "keep")
		return client.Do(req)
	}

	resp, err := send("/cross")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, "secret", originKey.Load())
	require.Empty(t, targetAPIKey.Load(), "a -H or secrets header must not reach another host")
	require.Equal(t, "keep", targetTemplate.Load(), "a template header stays on cross-host redirects")

	resp, err = send("/same")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, "secret", originKey.Load(), "same-host redirects keep the user header")
}
