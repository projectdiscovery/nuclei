package httpclientpool

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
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

func TestStripRedirectSensitiveHeadersTrustsOnlyTheURLHost(t *testing.T) {
	// A Host header a template sets is attacker-controlled in the sense that the
	// target can reflect it into an absolute Location. It must not define the
	// origin whose credentials may follow.
	initialReq, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/start", nil)
	require.NoError(t, err)
	initialReq.Host = "localhost"
	destReq, err := http.NewRequest(http.MethodGet, "http://localhost/next", nil)
	require.NoError(t, err)
	destReq = destReq.WithContext(WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{"x-api-key": {}}))
	destReq.Header.Set("X-API-Key", "secret")

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	require.Empty(t, destReq.Header.Get("X-API-Key"), "a template Host header is not a trusted origin")

	// A Host the user set with -H is marked, and is the origin the user asked for.
	initialReq, err = http.NewRequest(http.MethodGet, "http://127.0.0.1/start", nil)
	require.NoError(t, err)
	initialReq.Host = "localhost"
	destReq, err = http.NewRequest(http.MethodGet, "http://localhost/next", nil)
	require.NoError(t, err)
	destReq = destReq.WithContext(WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{
		"x-api-key": {},
		"host":      {},
	}))
	destReq.Header.Set("X-API-Key", "secret")

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	require.Equal(t, "secret", destReq.Header.Get("X-API-Key"), "a marked -H Host is the origin the user asked for")
}

func TestStripRedirectSensitiveHeadersRelativeRedirectUnderHostOverride(t *testing.T) {
	// A relative Location keeps the URL host, so a Host override must not turn
	// the redirect into a cross-host one.
	initialReq, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:8080/start", nil)
	require.NoError(t, err)
	initialReq.Host = "app.example"
	destReq, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:8080/next", nil)
	require.NoError(t, err)
	destReq = destReq.WithContext(WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{
		"x-api-key": {},
		"host":      {},
	}))
	destReq.Header.Set("X-API-Key", "secret")

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	require.Equal(t, "secret", destReq.Header.Get("X-API-Key"), "a relative redirect stays on the same host")
}

func TestRedirectKeepsCredentialsForAnAuthorizedHost(t *testing.T) {
	var received atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Store(r.Header.Get("X-Secret-Key"))
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://target.test/landed", http.StatusFound)
	}))
	defer origin.Close()

	// Distinct logical hostnames, so the redirect is cross-host and the
	// destination credential is re-applied from the secret's domains list rather
	// than surviving by accident.
	originAddr := origin.Listener.Addr().String()
	targetAddr := target.Listener.Addr().String()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		switch host {
		case "origin.test":
			return (&net.Dialer{}).DialContext(ctx, network, originAddr)
		case "target.test":
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}

	secretFile := filepath.Join(t.TempDir(), "secrets.yaml")
	secret := "static:\n  - type: Header\n    domains:\n      - target.test\n    headers:\n      - key: X-Secret-Key\n        value: from-secret\n"
	require.NoError(t, os.WriteFile(secretFile, []byte(secret), 0o600))
	provider, err := authprovider.NewFileAuthProvider(secretFile, nil)
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, "http://origin.test/start", nil)
	require.NoError(t, err)
	ctx := WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{"x-secret-key": {}})
	req = req.WithContext(WithRedirectAuthProvider(ctx, provider))
	req.Header.Set("X-Secret-Key", "from-secret")
	client := &http.Client{Transport: transport, CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "from-secret", received.Load(), "the redirect host is named in the same secret's domains list, so the credential is re-applied after the strip")
}

func TestRedirectSecretsAreScopedOnEveryHop(t *testing.T) {
	for _, tt := range []struct {
		name       string
		domain     string
		initial    string
		dest       string
		wantSecret string
	}{
		{name: "same host and port authorized", domain: "example.com:8443", initial: "https://example.com:8443/start", dest: "https://example.com:8443/next", wantSecret: "authorized"},
		{name: "same host different port rejected", domain: "example.com:8080", initial: "https://example.com:8443/start", dest: "https://example.com:8443/next"},
		{name: "subdomain rejected", domain: "example.com:8443", initial: "https://example.com:8443/start", dest: "https://sub.example.com:8443/next"},
		{name: "cross host with no marked headers", domain: "target.test", initial: "https://origin.test/start", dest: "https://target.test/next", wantSecret: "authorized"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			secretFile := filepath.Join(t.TempDir(), "secrets.yaml")
			secret := "static:\n  - type: Header\n    domains:\n      - " + tt.domain + "\n    headers:\n      - key: X-Secret-Key\n        value: authorized\n"
			require.NoError(t, os.WriteFile(secretFile, []byte(secret), 0o600))
			provider, err := authprovider.NewFileAuthProvider(secretFile, nil)
			require.NoError(t, err)
			initialReq, err := http.NewRequest(http.MethodGet, tt.initial, nil)
			require.NoError(t, err)
			destReq, err := http.NewRequest(http.MethodGet, tt.dest, nil)
			require.NoError(t, err)
			destReq = destReq.WithContext(WithRedirectAuthProvider(context.Background(), provider))
			if tt.name != "cross host with no marked headers" {
				destReq = destReq.WithContext(WithRedirectSensitiveHeaders(destReq.Context(), map[string]struct{}{"x-secret-key": {}}))
				destReq.Header.Set("X-Secret-Key", "inherited")
			}

			stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

			require.Equal(t, tt.wantSecret, destReq.Header.Get("X-Secret-Key"))
		})
	}
}

func TestRedirectPolicyRunsBeforeDestinationAuth(t *testing.T) {
	called := false
	strategy := &recordingAuthStrategy{applied: func() { called = true }}
	provider := testRedirectAuthProvider{strategies: []authx.AuthStrategy{strategy}}
	initialReq, err := http.NewRequest(http.MethodGet, "http://origin.test/start", nil)
	require.NoError(t, err)
	destReq, err := http.NewRequest(http.MethodGet, "http://target.test/next", nil)
	require.NoError(t, err)
	destReq = destReq.WithContext(WithRedirectAuthProvider(context.Background(), provider))

	err = makeCheckRedirectFunc(DontFollowRedirect, 10)(destReq, []*http.Request{initialReq})

	require.ErrorIs(t, err, http.ErrUseLastResponse)
	require.False(t, called, "a rejected redirect must not resolve destination auth")
}

type recordingAuthStrategy struct {
	authx.HeadersAuthStrategy
	applied func()
}

func (s *recordingAuthStrategy) HeaderNames() []string { return []string{"X-Secret-Key"} }
func (s *recordingAuthStrategy) Apply(*http.Request)   { s.applied() }
func (s *recordingAuthStrategy) ApplyOnRR(*retryablehttp.Request) {
	s.applied()
}

type testRedirectAuthProvider struct {
	strategies []authx.AuthStrategy
}

func (p testRedirectAuthProvider) LookupAddr(string) []authx.AuthStrategy { return p.strategies }
func (p testRedirectAuthProvider) LookupURL(*url.URL) []authx.AuthStrategy {
	return p.strategies
}
func (p testRedirectAuthProvider) LookupURLX(*urlutil.URL) []authx.AuthStrategy {
	return p.strategies
}
func (p testRedirectAuthProvider) GetTemplatePaths() []string { return nil }
func (p testRedirectAuthProvider) PreFetchSecrets() error     { return nil }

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
