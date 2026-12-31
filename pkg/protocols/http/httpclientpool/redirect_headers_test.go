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

func newHostOverrideClientRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	req.Host = "app.example"
	ctx := WithRedirectSensitiveHeaders(req.Context(), map[string]struct{}{
		"x-api-key": {},
		"host":      {},
	})
	req = req.WithContext(ctx)
	req.Header.Set("X-API-Key", "secret")
	return req
}

func TestRelativeRedirectUnderHostOverrideKeepsCredentialsAndHost(t *testing.T) {
	var seenHost, seenKey string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		seenHost = r.Host
		seenKey = r.Header.Get("X-API-Key")
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	req := newHostOverrideClientRequest(t, server.URL+"/start")
	client := &http.Client{CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "app.example", seenHost, "a relative redirect preserves the marked Host override")
	require.Equal(t, "secret", seenKey, "a relative redirect stays in the original URL origin")
}

func TestAbsoluteRedirectToInitialURLOriginKeepsCredential(t *testing.T) {
	var seenKey string
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, server.URL+"/next", http.StatusFound)
			return
		}
		seenKey = r.Header.Get("X-API-Key")
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	req := newHostOverrideClientRequest(t, server.URL+"/start")
	client := &http.Client{CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "secret", seenKey, "an absolute redirect to the original URL origin keeps marked credentials")
}

func TestRedirectKeepsCLIHeaderWithUnrelatedProvider(t *testing.T) {
	initialReq, err := http.NewRequest(http.MethodGet, "https://example.com/start", nil)
	require.NoError(t, err)
	destReq, err := http.NewRequest(http.MethodGet, "https://example.com/next", nil)
	require.NoError(t, err)
	ctx := WithRedirectSensitiveHeaders(context.Background(), map[string]struct{}{"x-cli-key": {}})
	ctx = WithRedirectAuthProvider(ctx, testRedirectAuthProvider{})
	destReq = destReq.WithContext(ctx)
	destReq.Header.Set("X-CLI-Key", "from-cli")

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	require.Equal(t, "from-cli", destReq.Header.Get("X-CLI-Key"),
		"an attached provider must not strip a CLI header whose name no destination secret declares")
}

func TestRedirectStripsOutOfScopeSecretCookiesByName(t *testing.T) {
	initialReq, err := http.NewRequest(http.MethodGet, "https://example.com:8080/start", nil)
	require.NoError(t, err)
	destReq, err := http.NewRequest(http.MethodGet, "https://example.com:8443/next", nil)
	require.NoError(t, err)
	provider := testRedirectAuthProvider{lookup: func(u *url.URL) []authx.AuthStrategy {
		if u != nil && u.Host == "example.com:8443" {
			return []authx.AuthStrategy{authx.NewCookiesAuthStrategy(&authx.Secret{
				Cookies: []authx.Cookie{{Key: "dest", Value: "allowed"}},
			})}
		}
		return nil
	}}
	ctx := WithRedirectSecretProvenance(context.Background(), map[string]struct{}{"cookie": {}}, map[string]struct{}{"sid": {}})
	ctx = WithRedirectAuthProvider(ctx, provider)
	destReq = destReq.WithContext(ctx)
	destReq.Header.Set("Cookie", "sid=origin-only; theme=dark")

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	cookies := map[string]string{}
	for _, cookie := range destReq.Cookies() {
		cookies[cookie.Name] = cookie.Value
	}
	require.NotContains(t, cookies, "sid", "origin-only secret cookie leaked to an unauthorized port")
	require.Equal(t, "dark", cookies["theme"], "template cookie must survive secret cookie filtering")
	require.Equal(t, "allowed", cookies["dest"], "destination-authorized cookie must be applied")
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
	ctx := WithRedirectSecretProvenance(context.Background(), map[string]struct{}{"x-secret-key": {}}, nil)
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
		{name: "same host different port rejected", domain: "example.com:8080", initial: "https://example.com:8080/start", dest: "https://example.com:8443/next"},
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
			ctx := WithRedirectAuthProvider(context.Background(), provider)
			if tt.name != "cross host with no marked headers" {
				ctx = WithRedirectSecretProvenance(ctx, map[string]struct{}{"x-secret-key": {}}, nil)
				destReq = destReq.WithContext(ctx)
				destReq.Header.Set("X-Secret-Key", "inherited")
			} else {
				destReq = destReq.WithContext(ctx)
			}

			stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

			require.Equal(t, tt.wantSecret, destReq.Header.Get("X-Secret-Key"))
		})
	}
}

func TestStripRedirectQueryAuthParamsFromGeneratedReferer(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{name: "plain secret", value: "secret"},
		{name: "semicolon in value", value: "a;b"},
		{name: "invalid percent escape in value", value: "a%b"},
		{name: "ampersand in value", value: "a&b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			referer := "http://origin.test/start?api_key=" + tt.value + "&keep=1"
			initialReq, err := http.NewRequest(http.MethodGet, referer, nil)
			require.NoError(t, err)
			destReq, err := http.NewRequest(http.MethodGet, "http://target.test/next", nil)
			require.NoError(t, err)
			ctx := WithRedirectSecretQueryParams(context.Background(), map[string]struct{}{"api_key": {}})
			destReq = destReq.WithContext(ctx)
			destReq.Header.Set("Referer", referer)

			stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

			require.Equal(t, "http://origin.test/start", destReq.Header.Get("Referer"))
		})
	}
}

func TestStripRedirectPreservesExplicitReferer(t *testing.T) {
	initialReq, err := http.NewRequest(http.MethodGet, "http://origin.test/start", nil)
	require.NoError(t, err)
	initialReq.Header.Set("Referer", "http://ref.example/page?api_key=explicit")
	destReq, err := http.NewRequest(http.MethodGet, "http://target.test/next", nil)
	require.NoError(t, err)
	ctx := WithRedirectSecretQueryParams(context.Background(), map[string]struct{}{"api_key": {}})
	destReq = destReq.WithContext(ctx)
	destReq.Header.Set("Referer", "http://ref.example/page?api_key=explicit")

	stripRedirectSensitiveHeaders(destReq, []*http.Request{initialReq})

	require.Equal(t, "http://ref.example/page?api_key=explicit", destReq.Header.Get("Referer"))
}

func TestRedirectRefererDoesNotCarryDestinationQuerySecret(t *testing.T) {
	var targetQuery, leakedReferer atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetQuery.Store(r.URL.Query().Get("api_key"))
		http.Redirect(w, r, "http://unrelated.test/landed", http.StatusFound)
	}))
	defer target.Close()
	unrelated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedReferer.Store(r.Header.Get("Referer"))
		_, _ = io.WriteString(w, "ok")
	}))
	defer unrelated.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://target.test/next", http.StatusFound)
	}))
	defer origin.Close()

	originAddr := origin.Listener.Addr().String()
	targetAddr := target.Listener.Addr().String()
	unrelatedAddr := unrelated.Listener.Addr().String()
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
		case "unrelated.test":
			return (&net.Dialer{}).DialContext(ctx, network, unrelatedAddr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	secretFile := filepath.Join(t.TempDir(), "secrets.yaml")
	secret := "static:\n  - type: Query\n    domains:\n      - target.test\n    params:\n      - key: api_key\n        value: from-secret\n"
	require.NoError(t, os.WriteFile(secretFile, []byte(secret), 0o600))
	provider, err := authprovider.NewFileAuthProvider(secretFile, nil)
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, "http://origin.test/start", nil)
	require.NoError(t, err)
	req = req.WithContext(WithRedirectAuthProvider(req.Context(), provider))
	client := &http.Client{Transport: transport, CheckRedirect: makeCheckRedirectFunc(FollowAllRedirect, 10)}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "from-secret", targetQuery.Load(), "the authorized destination must receive its query credential")
	referer, _ := leakedReferer.Load().(string)
	require.NotEmpty(t, referer)
	require.NotContains(t, referer, "api_key", "a Go-generated Referer must not carry the destination query secret")
	require.NotContains(t, referer, "from-secret", "a Go-generated Referer must not carry the destination query secret")
	require.Contains(t, referer, "http://target.test/next")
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
	lookup     func(*url.URL) []authx.AuthStrategy
}

func (p testRedirectAuthProvider) LookupAddr(string) []authx.AuthStrategy { return p.strategies }
func (p testRedirectAuthProvider) LookupURL(u *url.URL) []authx.AuthStrategy {
	if p.lookup != nil {
		return p.lookup(u)
	}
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
