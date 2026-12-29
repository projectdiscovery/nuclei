package authprovider

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestFileAuthProviderDynamicSecretConcurrentAccess(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret.yaml")
	secretData := []byte(`id: test-auth
info:
  name: test
  author: test
  severity: info
dynamic:
  - template: auth-template.yaml
    variables:
      - key: username
        value: test
    type: Header
    domains:
      - example.com
    headers:
      - key: Authorization
        value: "Bearer {{token}}"
`)
	require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

	var fetchCalls atomic.Int32
	provider, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
		fetchCalls.Add(1)
		time.Sleep(75 * time.Millisecond)
		dynamic.Extracted = map[string]interface{}{"token": "session-token"}
		return nil
	})
	require.NoError(t, err)

	const workers = 20
	barrier := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-barrier

			strategies := provider.LookupAddr("example.com")
			if len(strategies) == 0 {
				errs <- fmt.Errorf("no auth strategies found")
				return
			}

			req, reqErr := http.NewRequest(http.MethodGet, "https://example.com", nil)
			if reqErr != nil {
				errs <- reqErr
				return
			}
			for _, strategy := range strategies {
				strategy.Apply(req)
			}
			if got := req.Header.Get("Authorization"); got != "Bearer session-token" {
				errs <- fmt.Errorf("expected Authorization header to be set, got %q", got)
			}
		}()
	}

	close(barrier)
	wg.Wait()
	close(errs)

	for gotErr := range errs {
		require.NoError(t, gotErr)
	}
	require.Equal(t, int32(1), fetchCalls.Load(), "dynamic secret fetch should execute once")
}

func headerVal(h http.Header, key string) string {
	if vals := h[key]; len(vals) > 0 {
		return vals[0]
	}
	return h.Get(key)
}

func TestFileAuthProviderDynamicMultiSecretDomainScoping(t *testing.T) {
	t.Run("distinct domains do not leak credentials across hosts", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: multi-domain-dynamic
info:
  name: multi-domain-dynamic
  author: test
  severity: info
dynamic:
  - template: login.yaml
    variables:
      - key: username
        value: alice
    secrets:
      - type: Header
        domains:
          - api.example.com
        headers:
          - key: X-API-Key
            value: "{{api_key}}"
      - type: Cookie
        domains:
          - admin.example.com
        cookies:
          - key: admin_session
            value: "{{admin_cookie}}"
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		var fetchCalls atomic.Int32
		provider, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
			fetchCalls.Add(1)
			dynamic.Extracted = map[string]interface{}{
				"api_key":      "api-secret",
				"admin_cookie": "admin-secret",
			}
			return nil
		})
		require.NoError(t, err)

		// Standard http.Request (Apply)
		apiReq, err := http.NewRequest(http.MethodGet, "https://api.example.com/v1/items", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("api.example.com") {
			s.Apply(apiReq)
		}
		require.Equal(t, "api-secret", headerVal(apiReq.Header, "X-API-Key"))
		require.Empty(t, apiReq.Header.Get("Cookie"), "admin.example.com cookie must not leak to api.example.com")

		adminReq, err := http.NewRequest(http.MethodGet, "https://admin.example.com/panel", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("admin.example.com") {
			s.Apply(adminReq)
		}
		require.Equal(t, "admin_session=admin-secret", adminReq.Header.Get("Cookie"))
		require.Empty(t, headerVal(adminReq.Header, "X-API-Key"), "api.example.com header must not leak to admin.example.com")

		// retryablehttp.Request (ApplyOnRR)
		apiRR, err := retryablehttp.NewRequest(http.MethodGet, "https://api.example.com/v1/items", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupURL(apiRR.URL.URL) {
			s.ApplyOnRR(apiRR)
		}
		require.Equal(t, "api-secret", headerVal(apiRR.Header, "X-API-Key"))
		require.Empty(t, apiRR.Header.Get("Cookie"), "admin.example.com cookie must not leak to api.example.com via ApplyOnRR")

		adminRR, err := retryablehttp.NewRequest(http.MethodGet, "https://admin.example.com/panel", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupURL(adminRR.URL.URL) {
			s.ApplyOnRR(adminRR)
		}
		require.Equal(t, "admin_session=admin-secret", adminRR.Header.Get("Cookie"))
		require.Empty(t, headerVal(adminRR.Header, "X-API-Key"), "api.example.com header must not leak to admin.example.com via ApplyOnRR")

		require.Empty(t, provider.LookupAddr("unrelated.example.com"))
		require.Equal(t, int32(1), fetchCalls.Load(), "dynamic secret fetch should execute once")
	})

	t.Run("distinct domains-regex do not leak credentials across hosts", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: multi-regex-dynamic
info:
  name: multi-regex-dynamic
  author: test
  severity: info
dynamic:
  - template: login.yaml
    variables:
      - key: username
        value: alice
    secrets:
      - type: BearerToken
        domains-regex:
          - '^api\.example\.com$'
        token: "{{api_token}}"
      - type: Header
        domains-regex:
          - '^admin\.example\.com$'
        headers:
          - key: X-Admin-Token
            value: "{{admin_token}}"
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		var fetchCalls atomic.Int32
		provider, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
			fetchCalls.Add(1)
			dynamic.Extracted = map[string]interface{}{
				"api_token":   "bearer-123",
				"admin_token": "admin-456",
			}
			return nil
		})
		require.NoError(t, err)

		apiReq, err := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("api.example.com") {
			s.Apply(apiReq)
		}
		require.Equal(t, "Bearer bearer-123", apiReq.Header.Get("Authorization"))
		require.Empty(t, apiReq.Header.Get("X-Admin-Token"))

		adminReq, err := http.NewRequest(http.MethodGet, "https://admin.example.com/", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("admin.example.com") {
			s.Apply(adminReq)
		}
		require.Equal(t, "admin-456", adminReq.Header.Get("X-Admin-Token"))
		require.Empty(t, adminReq.Header.Get("Authorization"))
		require.Equal(t, int32(1), fetchCalls.Load())
	})

	t.Run("multiple secrets targeting same domain all apply and fetch once", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: same-domain-multi-secret
info:
  name: same-domain-multi-secret
  author: test
  severity: info
dynamic:
  - template: login.yaml
    variables:
      - key: username
        value: alice
    secrets:
      - type: Header
        domains:
          - api.example.com
        headers:
          - key: X-API-Key
            value: "{{api_key}}"
      - type: Cookie
        domains:
          - api.example.com
        cookies:
          - key: session
            value: "{{sess}}"
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		var fetchCalls atomic.Int32
		provider, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
			fetchCalls.Add(1)
			dynamic.Extracted = map[string]interface{}{
				"api_key": "k1",
				"sess":    "s1",
			}
			return nil
		})
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("api.example.com") {
			s.Apply(req)
		}
		require.Equal(t, "k1", headerVal(req.Header, "X-API-Key"))
		require.Equal(t, "session=s1", req.Header.Get("Cookie"))
		require.Equal(t, int32(1), fetchCalls.Load())
	})

	t.Run("inline secret and secrets array remain scoped to their own domains", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: mixed-inline-and-list
info:
  name: mixed-inline-and-list
  author: test
  severity: info
dynamic:
  - template: login.yaml
    variables:
      - key: username
        value: alice
    type: Header
    domains:
      - app.example.com
    headers:
      - key: X-App-Token
        value: "{{app_tok}}"
    secrets:
      - type: Header
        domains:
          - api.example.com
        headers:
          - key: X-API-Token
            value: "{{api_tok}}"
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		var fetchCalls atomic.Int32
		provider, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
			fetchCalls.Add(1)
			dynamic.Extracted = map[string]interface{}{
				"app_tok": "app-1",
				"api_tok": "api-2",
			}
			return nil
		})
		require.NoError(t, err)

		appReq, err := http.NewRequest(http.MethodGet, "https://app.example.com/", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("app.example.com") {
			s.Apply(appReq)
		}
		require.Equal(t, "app-1", headerVal(appReq.Header, "X-App-Token"))
		require.Empty(t, headerVal(appReq.Header, "X-API-Token"))

		apiReq, err := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("api.example.com") {
			s.Apply(apiReq)
		}
		require.Equal(t, "api-2", headerVal(apiReq.Header, "X-API-Token"))
		require.Empty(t, headerVal(apiReq.Header, "X-App-Token"))
		require.Equal(t, int32(1), fetchCalls.Load())
	})

	t.Run("concurrent cross-domain lookups fetch once and isolate credentials", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: concurrent-multi-domain
info:
  name: concurrent-multi-domain
  author: test
  severity: info
dynamic:
  - template: login.yaml
    variables:
      - key: username
        value: alice
    secrets:
      - type: Header
        domains:
          - api.example.com
        headers:
          - key: X-API-Key
            value: "{{api_key}}"
      - type: Header
        domains:
          - admin.example.com
        headers:
          - key: X-Admin-Key
            value: "{{admin_key}}"
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		var fetchCalls atomic.Int32
		provider, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
			fetchCalls.Add(1)
			time.Sleep(50 * time.Millisecond)
			dynamic.Extracted = map[string]interface{}{
				"api_key":   "api-val",
				"admin_key": "admin-val",
			}
			return nil
		})
		require.NoError(t, err)

		const workers = 20
		barrier := make(chan struct{})
		errs := make(chan error, workers)
		var wg sync.WaitGroup
		wg.Add(workers)

		for i := 0; i < workers; i++ {
			isAPI := i%2 == 0
			go func() {
				defer wg.Done()
				<-barrier

				host := "admin.example.com"
				if isAPI {
					host = "api.example.com"
				}
				req, reqErr := http.NewRequest(http.MethodGet, "https://"+host, nil)
				if reqErr != nil {
					errs <- reqErr
					return
				}
				for _, s := range provider.LookupAddr(host) {
					s.Apply(req)
				}
				if isAPI {
					if headerVal(req.Header, "X-API-Key") != "api-val" || headerVal(req.Header, "X-Admin-Key") != "" {
						errs <- fmt.Errorf("api request got X-API-Key=%q X-Admin-Key=%q", headerVal(req.Header, "X-API-Key"), headerVal(req.Header, "X-Admin-Key"))
					}
				} else {
					if headerVal(req.Header, "X-Admin-Key") != "admin-val" || headerVal(req.Header, "X-API-Key") != "" {
						errs <- fmt.Errorf("admin request got X-Admin-Key=%q X-API-Key=%q", headerVal(req.Header, "X-Admin-Key"), headerVal(req.Header, "X-API-Key"))
					}
				}
			}()
		}

		close(barrier)
		wg.Wait()
		close(errs)

		for gotErr := range errs {
			require.NoError(t, gotErr)
		}
		require.Equal(t, int32(1), fetchCalls.Load())
	})

	t.Run("PreFetchSecrets and nested re-entry during fetch", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: prefetch-and-reentry
info:
  name: prefetch-and-reentry
  author: test
  severity: info
dynamic:
  - template: login.yaml
    variables:
      - key: username
        value: alice
    secrets:
      - type: Header
        domains:
          - api.example.com
          - api.example.com:443
        headers:
          - key: X-API-Key
            value: "{{api_key}}"
      - type: Header
        domains:
          - admin.example.com
        headers:
          - key: X-Admin-Key
            value: "{{admin_key}}"
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		var provider AuthProvider
		var fetchCalls atomic.Int32
		var nestedHeader string
		var err error
		provider, err = NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
			fetchCalls.Add(1)
			nestedReq, reqErr := http.NewRequest(http.MethodPost, "https://api.example.com/login", nil)
			if reqErr != nil {
				return reqErr
			}
			for _, s := range provider.LookupAddr("api.example.com") {
				s.Apply(nestedReq)
			}
			nestedHeader = headerVal(nestedReq.Header, "X-API-Key")
			dynamic.Extracted = map[string]interface{}{
				"api_key":   "api-resolved",
				"admin_key": "admin-resolved",
			}
			return nil
		})
		require.NoError(t, err)

		require.NoError(t, provider.PreFetchSecrets())
		require.Equal(t, int32(1), fetchCalls.Load())
		require.Empty(t, nestedHeader, "nested lookup during fetch must not apply unresolved placeholder")

		require.Len(t, provider.LookupAddr("api.example.com:443"), 1, "duplicate normalized domains should register once")
		apiReq, err := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
		require.NoError(t, err)
		for _, s := range provider.LookupAddr("api.example.com") {
			s.Apply(apiReq)
		}
		require.Equal(t, "api-resolved", headerVal(apiReq.Header, "X-API-Key"))
		require.Empty(t, headerVal(apiReq.Header, "X-Admin-Key"))
		require.Equal(t, int32(1), fetchCalls.Load())
	})
}

func TestFileAuthProviderDeduplicatesNormalizedEntries(t *testing.T) {
	t.Run("static secret deduplicates normalized domains and regexes", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: static-dedupe
info:
  name: static-dedupe
  author: test
  severity: info
static:
  - type: Header
    domains:
      - api.example.com
      - API.example.com
      - api.example.com:80
      - api.example.com:443
    domains-regex:
      - '^regex\.example\.com$'
      - '^regex\.example\.com$'
    headers:
      - key: X-API-Key
        value: static-key
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		provider, err := NewFileAuthProvider(secretFile, nil)
		require.NoError(t, err)

		require.Len(t, provider.LookupAddr("api.example.com"), 1, "normalized duplicate domains should register once")
		require.Len(t, provider.LookupAddr("API.EXAMPLE.COM"), 1, "case-folded lookup should return one strategy")
		require.Len(t, provider.LookupAddr("regex.example.com"), 1, "duplicate regexes should register once")
		require.Len(t, provider.(*FileAuthProvider).compiledPatterns, 1, "duplicate regexes should compile once")
	})

	t.Run("dynamic secrets sharing a regex compile it once and apply each once", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "secret.yaml")
		secretData := []byte(`id: dynamic-regex-dedupe
info:
  name: dynamic-regex-dedupe
  author: test
  severity: info
dynamic:
  - template: login.yaml
    variables:
      - key: username
        value: alice
    secrets:
      - type: Header
        domains-regex:
          - '^api\.example\.com$'
          - '^api\.example\.com$'
        headers:
          - key: X-API-Key
            value: "{{api_key}}"
      - type: Cookie
        domains-regex:
          - '^api\.example\.com$'
        cookies:
          - key: session
            value: "{{sess}}"
`)
		require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

		provider, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
			dynamic.Extracted = map[string]interface{}{
				"api_key": "key-value",
				"sess":    "session-value",
			}
			return nil
		})
		require.NoError(t, err)
		require.Len(t, provider.(*FileAuthProvider).compiledPatterns, 1, "shared regex should compile once")

		strategies := provider.LookupAddr("api.example.com")
		require.Len(t, strategies, 2, "each secret should be applied once")

		req, err := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
		require.NoError(t, err)
		for _, s := range strategies {
			s.Apply(req)
		}
		require.Equal(t, "key-value", headerVal(req.Header, "X-API-Key"))
		require.Equal(t, "session=session-value", req.Header.Get("Cookie"))
	})
}

// newTestProvider builds a provider over secrets given in memory, without a file.
func newTestProvider(t *testing.T, secrets []authx.Secret) *FileAuthProvider {
	t.Helper()
	f := &FileAuthProvider{store: &authx.Authx{Secrets: secrets}}
	require.NoError(t, f.init())
	return f
}

// A domain regex names a host, so it must not also select the hosts that merely
// contain that name: a secret is applied to whatever the pattern matches.
func TestDomainsRegexMatchesOnlyTheNamedHost(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{{
		Type:         "BearerToken",
		DomainsRegex: []string{`example\.com`},
		Token:        "secret-token",
	}})

	if got := len(f.LookupAddr("example.com")); got != 1 {
		t.Fatalf("example.com matched %d strategies, want 1", got)
	}
	for _, host := range []string{"example.com.attacker.test", "notexample.com", "api.example.com", "example.com.evil"} {
		if got := len(f.LookupAddr(host)); got != 0 {
			t.Errorf("%s matched %d strategies, want 0: the secret would be sent to a host the pattern does not name", host, got)
		}
	}

	// A pattern that names a subdomain still matches it.
	sub := newTestProvider(t, []authx.Secret{{
		Type:         "BearerToken",
		DomainsRegex: []string{`.*\.example\.com`},
		Token:        "secret-token",
	}})
	if got := len(sub.LookupAddr("api.example.com")); got != 1 {
		t.Fatalf("api.example.com matched %d strategies, want 1", got)
	}
	if got := len(sub.LookupAddr("api.example.com.attacker.test")); got != 0 {
		t.Fatalf("api.example.com.attacker.test matched %d strategies, want 0", got)
	}
}

// A secret declared without a port applies on every port of its host, and a
// host written with a root dot is the same host.
func TestSecretAppliesOnEveryPort(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{{
		Type:    "BearerToken",
		Domains: []string{"example.com"},
		Token:   "secret-token",
	}})

	for _, host := range []string{"example.com", "example.com:80", "example.com:443", "example.com:8443", "EXAMPLE.com:8443", "example.com."} {
		if got := len(f.LookupAddr(host)); got != 1 {
			t.Errorf("%s matched %d strategies, want 1", host, got)
		}
	}
	if got := len(f.LookupAddr("api.example.com:8443")); got != 0 {
		t.Errorf("api.example.com:8443 matched %d strategies, want 0", got)
	}

	u, err := url.Parse("https://example.com:8443/login")
	if err != nil {
		t.Fatal(err)
	}
	if got := len(f.LookupURL(u)); got != 1 {
		t.Fatalf("the URL on port 8443 matched %d strategies, want 1", got)
	}
}

// A domain that names a port stays scoped to that port.
func TestSecretKeepsDeclaredPort(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{{
		Type:    "BearerToken",
		Domains: []string{"api.example.com:8443"},
		Token:   "secret-token",
	}})

	if got := len(f.LookupAddr("api.example.com:8443")); got != 1 {
		t.Fatalf("api.example.com:8443 matched %d strategies, want 1", got)
	}
	for _, host := range []string{"api.example.com:8080", "api.example.com"} {
		if got := len(f.LookupAddr(host)); got != 0 {
			t.Errorf("%s matched %d strategies, want 0", host, got)
		}
	}
}

// A domain that names a default port stays limited to the default ports.
func TestSecretKeepsDeclaredDefaultPort(t *testing.T) {
	for _, domain := range []string{"example.com:80", "example.com:443"} {
		t.Run(domain, func(t *testing.T) {
			f := newTestProvider(t, []authx.Secret{{
				Type:    "BearerToken",
				Domains: []string{domain},
				Token:   "secret-token",
			}})

			for _, host := range []string{"example.com", "example.com:80", "example.com:443"} {
				if got := len(f.LookupAddr(host)); got != 1 {
					t.Errorf("%s matched %d strategies, want 1", host, got)
				}
			}
			if got := len(f.LookupAddr("example.com:8080")); got != 0 {
				t.Errorf("example.com:8080 matched %d strategies, want 0", got)
			}
		})
	}
}

// A default-port declaration does not hide a no-port declaration for the same
// host: the no-port entry still applies on every port.
func TestSecretKeepsNoPortAlongsideDefaultPort(t *testing.T) {
	tests := []struct {
		name    string
		domains []string
	}{
		{name: "default 80 before no port", domains: []string{"example.com:80", "example.com"}},
		{name: "default 443 before no port", domains: []string{"example.com:443", "example.com"}},
		{name: "no port before default 80", domains: []string{"example.com", "example.com:80"}},
		{name: "no port before default 443", domains: []string{"example.com", "example.com:443"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newTestProvider(t, []authx.Secret{{
				Type:    "BearerToken",
				Domains: test.domains,
				Token:   "secret-token",
			}})

			for _, host := range []string{"example.com:8443", "example.com:8080"} {
				if got := len(f.LookupAddr(host)); got != 1 {
					t.Errorf("%s matched %d strategies, want 1", host, got)
				}
			}
		})
	}
}

// An empty host declaration does not wipe the port scope of a later entry.
func TestEmptyHostDomainDoesNotWidenPort(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{{
		Type:    "BearerToken",
		Domains: []string{":80", "api.example.com:8443", ""},
		Token:   "secret-token",
	}})

	if got := len(f.LookupAddr("api.example.com:9999")); got != 0 {
		t.Errorf("api.example.com:9999 matched %d strategies, want 0", got)
	}
	if got := len(f.LookupAddr("api.example.com:8443")); got != 1 {
		t.Errorf("api.example.com:8443 matched %d strategies, want 1", got)
	}
}

// A secret that names a host with a custom port and with no port applies once
// on every port, wherever the no-port domain appears in the list.
func TestCustomPortAndNoPortApplyOnce(t *testing.T) {
	for _, domains := range [][]string{
		{"example.com:8443", "example.com"},
		{"example.com", "example.com:8443"},
		{"example.com:8443", "example.com:80", "example.com"},
	} {
		f := newTestProvider(t, []authx.Secret{{
			Type:    "BearerToken",
			Domains: domains,
			Token:   "secret-token",
		}})
		for _, addr := range []string{"example.com", "example.com:8443", "example.com:8080", "example.com:80"} {
			if got := len(f.LookupAddr(addr)); got != 1 {
				t.Errorf("%v: %s matched %d strategies, want 1", domains, addr, got)
			}
		}
	}
}

// A domain regex that names a port still matches the host with that port.
func TestDomainsRegexNamesPort(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		matches []string
		misses  []string
	}{
		{
			name:    "host with port",
			pattern: `example\.com:8443`,
			matches: []string{"example.com:8443"},
			misses:  []string{"example.com", "example.com:8080"},
		},
		{
			name:    "bracketed IPv6 with port",
			pattern: `\[::1\]:8443`,
			matches: []string{"[::1]:8443"},
			misses:  []string{"[::1]", "[::1]:8080"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newTestProvider(t, []authx.Secret{{
				Type:         "BearerToken",
				DomainsRegex: []string{test.pattern},
				Token:        "secret-token",
			}})
			for _, host := range test.matches {
				if got := len(f.LookupAddr(host)); got != 1 {
					t.Errorf("%s matched %d strategies, want 1", host, got)
				}
			}
			for _, host := range test.misses {
				if got := len(f.LookupAddr(host)); got != 0 {
					t.Errorf("%s matched %d strategies, want 0", host, got)
				}
			}
		})
	}
}

// A domain regex still matches host spellings visitors already used with it.
func TestDomainsRegexKeepsHostSpellings(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		matches []string
		misses  []string
	}{
		{
			name:    "start anchor matches only the named host",
			pattern: `^example\.com`,
			matches: []string{"example.com"},
			misses:  []string{"example.com.attacker.test", "notexample.com"},
		},
		{
			name:    "alternation with end anchor anchors every branch at the end",
			pattern: `foo\.com|bar\.com$`,
			matches: []string{"foo.com", "bar.com", "api.bar.com"},
			misses:  []string{"foo.com.attacker.test", "attackerbar.com", "xfoo.com"},
		},
		{
			name:    "end anchor matches the named host and its subdomains only",
			pattern: `example\.com$`,
			matches: []string{"example.com", "api.example.com"},
			misses:  []string{"notexample.com", "example.com.evil"},
		},
		{
			name:    "end anchor with an empty match at the end names no host",
			pattern: `x*$`,
			matches: []string{"xx"},
			misses:  []string{"example.com"},
		},
		{
			name:    "grouped end anchor matches the named host and its subdomains",
			pattern: `(?:example\.com$)`,
			matches: []string{"example.com", "api.example.com"},
			misses:  []string{"notexample.com", "example.com.evil"},
		},
		{
			name:    "explicit end-of-text anchor matches the named host and its subdomains",
			pattern: `example\.com\z`,
			matches: []string{"example.com", "api.example.com"},
			misses:  []string{"notexample.com", "example.com.evil"},
		},
		{
			name:    "end anchor followed by a word boundary still keeps the start free",
			pattern: `example\.com$\b`,
			matches: []string{"example.com", "api.example.com"},
			misses:  []string{"example.com.attacker.test", "notexample.com"},
		},
		{
			name:    "end anchor followed by an empty group still keeps the start free",
			pattern: `example\.com$(?:)`,
			matches: []string{"example.com", "api.example.com"},
			misses:  []string{"example.com.attacker.test", "notexample.com"},
		},
		{
			name:    "a word boundary is not rebased by a later label",
			pattern: `\B\.example\.com$\b|x\.example\.com$\b`,
			matches: []string{"x.example.com"},
			misses:  []string{"notx.example.com"},
		},
		{
			name:    "a capture around a trailing word boundary still keeps the start free",
			pattern: `example\.com$(\b)`,
			matches: []string{"example.com", "api.example.com"},
			misses:  []string{"example.com.attacker.test", "notexample.com"},
		},
		{
			name:    "a start anchor inside an alternative is not rebased by a later label",
			pattern: `^\.?example\.com$|x\.example\.com$`,
			matches: []string{"example.com", "x.example.com"},
			misses:  []string{"notx.example.com", "notexample.com"},
		},
		{
			name:    "a branch that starts inside a label does not hide the branch that matches",
			pattern: `api\.example\.com|example\.com$`,
			matches: []string{"notapi.example.com", "api.example.com", "www.example.com"},
			misses:  []string{"api.example.com.evil"},
		},
		{
			name:    "alternation with start anchor anchors every branch at both ends",
			pattern: `^foo\.com|bar\.com`,
			matches: []string{"foo.com", "bar.com"},
			misses:  []string{"notbar.com", "foo.com.attacker.test"},
		},
		{
			name:    "anchored suffix matches subdomains",
			pattern: `\.example\.com$`,
			matches: []string{"api.example.com", "api.example.com:8443"},
			misses:  []string{"example.com", "example.com.evil"},
		},
		{
			name:    "case-sensitive pattern matches original host case",
			pattern: `Example\.com`,
			matches: []string{"Example.com"},
			misses:  []string{"example.org"},
		},
		{
			name:    "root dot pattern matches dotted and bare host",
			pattern: `example\.com\.`,
			matches: []string{"example.com.", "example.com"},
			misses:  []string{"example.org"},
		},
		{
			name:    "bracketed IPv6 pattern matches bracketed host",
			pattern: `\[::1\]`,
			matches: []string{"[::1]", "[::1]:8080"},
			misses:  []string{"[::2]"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newTestProvider(t, []authx.Secret{{
				Type:         "BearerToken",
				DomainsRegex: []string{test.pattern},
				Token:        "secret-token",
			}})
			for _, host := range test.matches {
				if got := len(f.LookupAddr(host)); got != 1 {
					t.Errorf("%s matched %d strategies, want 1", host, got)
				}
			}
			for _, host := range test.misses {
				if got := len(f.LookupAddr(host)); got != 0 {
					t.Errorf("%s matched %d strategies, want 0", host, got)
				}
			}
		})
	}
}

// When several secrets name one host, the order they are declared in decides
// which one is applied last, and that order must not change between lookups.
func TestLookupOrderFollowsTheSecretsFile(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{
		{Type: "BearerToken", Domains: []string{"example.com"}, Token: "first"},
		{Type: "BearerToken", Domains: []string{"example.com"}, Token: "second"},
	})

	for i := 0; i < 50; i++ {
		strategies := f.LookupAddr("example.com")
		if len(strategies) != 2 {
			t.Fatalf("matched %d strategies, want 2", len(strategies))
		}
		first, ok := strategies[0].(*authx.BearerTokenAuthStrategy)
		if !ok {
			t.Fatalf("strategy 0 is %T", strategies[0])
		}
		if first.Data.Token != "first" {
			t.Fatalf("lookup %d returned %q first, want the first declared secret", i, first.Data.Token)
		}
	}
}

// A domain regex is wrapped so it has to match the whole host, and a pattern
// that ends inside a quoted literal must still compile: the quote is closed
// before the closing group, instead of swallowing it.
func TestDomainsRegexKeepsQuotedPattern(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{{
		Type:         "BearerToken",
		DomainsRegex: []string{`\Qexample.com`},
		Token:        "secret-token",
	}})

	if got := len(f.LookupAddr("example.com")); got != 1 {
		t.Fatalf("a quoted pattern matched %d strategies on the host it names, want 1", got)
	}
	if got := len(f.LookupAddr("example.com.attacker.test")); got != 0 {
		t.Fatalf("a quoted pattern matched %d strategies on another host, want 0", got)
	}

	quoted := newTestProvider(t, []authx.Secret{{
		Type:         "BearerToken",
		DomainsRegex: []string{`(?:\Qfoo\Q\E|)example\.com`},
		Token:        "secret-token",
	}})
	require.Len(t, quoted.LookupAddr("example.com"), 1, "a quote mark inside a literal does not open another literal")
	require.Len(t, quoted.LookupAddr(`foo\Qexample.com`), 1)
}

// A domain regex that does not compile is an error in the secrets file, not a
// secret that quietly stops applying.
func TestInvalidDomainsRegexIsAnError(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret.yaml")
	secretData := []byte(`id: bad-regex
info:
  name: bad-regex
  author: test
  severity: info
static:
  - type: BearerToken
    domains-regex:
      - 'example(.com'
    token: secret-token
`)
	require.NoError(t, os.WriteFile(secretFile, secretData, 0o600))

	if _, err := NewFileAuthProvider(secretFile, nil); err == nil {
		t.Fatal("a secrets file with an invalid domain regex was accepted")
	}
}

// Strategies are applied one after another, so the last secret declared for a
// host is the one that wins. That holds when several secrets share a pattern,
// and when an exact domain and a regex both name the host.
func TestLookupOrderFollowsDeclarationAcrossMatchers(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{
		{Type: "BearerToken", DomainsRegex: []string{`example\.com`}, Token: "a"},
		{Type: "BearerToken", DomainsRegex: []string{`.*\.com`}, Token: "b"},
		{Type: "BearerToken", DomainsRegex: []string{`example\.com`}, Token: "c"},
	})

	tokens := func(strategies []authx.AuthStrategy) []string {
		var out []string
		for _, strategy := range strategies {
			bearer, ok := strategy.(*authx.BearerTokenAuthStrategy)
			if !ok {
				t.Fatalf("strategy is %T", strategy)
			}
			out = append(out, bearer.Data.Token)
		}
		return out
	}

	require.Equal(t, []string{"a", "b", "c"}, tokens(f.LookupAddr("example.com")),
		"repeated patterns keep the order their secrets are declared in")

	mixed := newTestProvider(t, []authx.Secret{
		{Type: "BearerToken", DomainsRegex: []string{`.*\.com`}, Token: "regex"},
		{Type: "BearerToken", Domains: []string{"example.com"}, Token: "exact"},
		{Type: "BearerToken", DomainsRegex: []string{`example\.com`}, Token: "later-regex"},
	})
	require.Equal(t, []string{"regex", "exact", "later-regex"}, tokens(mixed.LookupAddr("example.com")),
		"an exact domain does not jump ahead of a regex declared before it")
}

// A regex keeps the case of the host it is matched against, so a pattern that
// asks for a case-sensitive match still gets one, and an exact domain does not.
func TestDomainsRegexKeepsHostCase(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{{
		Type:         "BearerToken",
		DomainsRegex: []string{`Example\.com`},
		Token:        "secret-token",
	}})

	if got := len(f.LookupAddr("Example.com")); got != 1 {
		t.Fatalf("the host as the pattern writes it matched %d strategies, want 1", got)
	}
	if got := len(f.LookupAddr("example.com")); got != 0 {
		t.Fatalf("a case-sensitive pattern matched the lower-case host: %d strategies", got)
	}
}

// A pattern that names the root-dotted form of a host still applies, whichever
// spelling the lookup uses.
func TestDomainsRegexMatchesRootDottedHost(t *testing.T) {
	f := newTestProvider(t, []authx.Secret{{
		Type:         "BearerToken",
		DomainsRegex: []string{`example\.com\.`},
		Token:        "secret-token",
	}})

	for _, host := range []string{"example.com.", "example.com"} {
		if got := len(f.LookupAddr(host)); got != 1 {
			t.Errorf("%s matched %d strategies, want 1", host, got)
		}
	}
}

// A dynamic secret whose only domain is a bare port registered no entry, so the
// provider never fetched it and its fetch error was dropped. The file is
// refused at load time instead, for every spelling that normalises to no host.
func TestDynamicSecretWithoutAHostIsRefused(t *testing.T) {
	for _, domain := range []string{":80", ".", "[]"} {
		t.Run(domain, func(t *testing.T) {
			testDynamicSecretWithoutAHost(t, domain)
		})
	}
}

func testDynamicSecretWithoutAHost(t *testing.T, domain string) {
	t.Helper()
	secretFile := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secretFile, []byte(strings.ReplaceAll(`
dynamic:
  - template: auth-template.yaml
    variables:
      - key: username
        value: test
    type: Header
    domains:
      - "{{DOMAIN}}"
    headers:
      - key: Authorization
        value: "Bearer {{token}}"
`, "{{DOMAIN}}", domain)), 0o600))

	var fetchCalls atomic.Int32
	_, err := NewFileAuthProvider(secretFile, func(dynamic *authx.Dynamic) error {
		fetchCalls.Add(1)
		return nil
	})

	require.Error(t, err)
	require.Contains(t, err.Error(), "no host")
	require.Zero(t, fetchCalls.Load(), "a secret that names no host is refused, not fetched")
}
