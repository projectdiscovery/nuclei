package runner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	headlessprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// simulateOnResultCallback reproduces the OnResult callback from lazy.go.
// It silently skips events without operator results and only errors post-execution
// if no data was extracted at all.
func simulateOnResultCallback(templatePath string, events []*output.InternalWrappedEvent) (map[string]interface{}, error) {
	data := map[string]interface{}{}

	for _, e := range events {
		if e == nil {
			continue
		}
		if !e.HasOperatorResult() {
			continue
		}
		for k, v := range e.OperatorsResult.DynamicValues {
			for _, value := range v {
				oldVal, ok := data[k]
				if !ok || len(value) > len(oldVal.(string)) {
					data[k] = value
				}
			}
		}
		for k, v := range e.OperatorsResult.Extracts {
			if len(v) > 0 {
				data[k] = v[0]
			}
		}
	}

	var finalErr error
	if len(data) == 0 {
		finalErr = fmt.Errorf("no extracted values found for template: %s", templatePath)
	}
	return data, finalErr
}

// flowEvents returns a pair of events simulating a flow: http(1) && http(2)
// where http(1) has no matchers and http(2) has extractors.
func flowEvents() []*output.InternalWrappedEvent {
	return []*output.InternalWrappedEvent{
		{InternalEvent: map[string]interface{}{"status_code": 200}},
		{
			OperatorsResult: &operators.Result{
				Matched: true,
				Extracts: map[string][]string{
					"userid":     {"USER-042"},
					"customerid": {"CUST-001"},
				},
			},
			InternalEvent: map[string]interface{}{"status_code": 200},
		},
	}
}

// TestCallbackWorksWithFlowTemplate verifies that the OnResult callback
// correctly handles flow templates (e.g., flow: http(1) && http(2)) where
// the first request has no matchers/extractors and the second has extractors.
// Regression test for #7295.
func TestCallbackWorksWithFlowTemplate(t *testing.T) {
	data, err := simulateOnResultCallback("login.yaml", flowEvents())

	require.Equal(t, "USER-042", data["userid"])
	require.Equal(t, "CUST-001", data["customerid"])
	require.NoError(t, err, "should not error when data is extracted from a later event")
}

// TestCallbackSingleRequest verifies single-request templates still work.
func TestCallbackSingleRequest(t *testing.T) {
	events := []*output.InternalWrappedEvent{
		{
			OperatorsResult: &operators.Result{
				Matched: true,
				Extracts: map[string][]string{
					"token": {"abc123"},
				},
			},
			InternalEvent: map[string]interface{}{},
		},
	}

	data, err := simulateOnResultCallback("auth.yaml", events)

	require.NoError(t, err)
	require.Equal(t, "abc123", data["token"])
}

// TestCallbackNoExtraction verifies error is returned when nothing is extracted.
func TestCallbackNoExtraction(t *testing.T) {
	events := []*output.InternalWrappedEvent{
		{InternalEvent: map[string]interface{}{"status_code": 404}},
	}

	data, err := simulateOnResultCallback("auth.yaml", events)

	require.Error(t, err)
	require.Contains(t, err.Error(), "no extracted values")
	require.Empty(t, data)
}

// TestCallbackNilEvent verifies nil events are safely ignored.
func TestCallbackNilEvent(t *testing.T) {
	events := []*output.InternalWrappedEvent{nil}

	data, err := simulateOnResultCallback("auth.yaml", events)

	require.Error(t, err)
	require.Contains(t, err.Error(), "no extracted values")
	require.Empty(t, data)
}

// TestCallbackDynamicValues verifies dynamic values (internal extractors) are captured.
func TestCallbackDynamicValues(t *testing.T) {
	events := []*output.InternalWrappedEvent{
		{
			OperatorsResult: &operators.Result{
				Matched: true,
				DynamicValues: map[string][]string{
					"session": {"sess-xyz-123", "sess-a"},
				},
			},
			InternalEvent: map[string]interface{}{},
		},
	}

	data, err := simulateOnResultCallback("auth.yaml", events)

	require.NoError(t, err)
	require.Equal(t, "sess-xyz-123", data["session"], "should pick the longest value")
}

func TestSkipSecretFileOnAuthTemplate(t *testing.T) {
	t.Run("nil template is a no-op", func(t *testing.T) {
		restore := skipSecretFileOnAuthTemplate(nil)
		require.NotPanics(t, restore)
	})

	t.Run("sets skip during fetch and restores previous values", func(t *testing.T) {
		alreadySkipped := &httpprotocol.Request{SkipSecretFile: true}
		needsSkip := &httpprotocol.Request{}
		headlessSkipped := &headlessprotocol.Request{SkipSecretFile: true}
		headlessNeedsSkip := &headlessprotocol.Request{}
		tmpl := &templates.Template{
			RequestsHTTP:     []*httpprotocol.Request{alreadySkipped, needsSkip},
			RequestsHeadless: []*headlessprotocol.Request{headlessSkipped, headlessNeedsSkip},
		}
		tmpl.RequestsQueue = []protocols.Request{alreadySkipped, needsSkip, headlessSkipped, headlessNeedsSkip}

		restore := skipSecretFileOnAuthTemplate(tmpl)
		require.True(t, alreadySkipped.SkipSecretFile)
		require.True(t, needsSkip.SkipSecretFile)
		require.True(t, headlessSkipped.SkipSecretFile)
		require.True(t, headlessNeedsSkip.SkipSecretFile)

		restore()
		require.True(t, alreadySkipped.SkipSecretFile, "templates that already skipped secret-file must stay skipped")
		require.False(t, needsSkip.SkipSecretFile, "scan-time ApplyAuth must remain enabled after login fetch")
		require.True(t, headlessSkipped.SkipSecretFile, "headless templates that already skipped secret-file must stay skipped")
		require.False(t, headlessNeedsSkip.SkipSecretFile, "headless scan-time ApplyAuth must remain enabled after login fetch")
	})
}

// Prefetching a headless login template must not deadlock: the login page must
// run with the secret-file provider off, and the fetch owner must be able to
// call the dynamic secret's storage hooks without waiting on its fetch lock.
func TestPrefetchHeadlessLoginTemplateDoesNotDeadlock(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("no system chrome/chromium found; skipping headless login template test")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html><body>tok-abc123</body></html>")
	}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	root := t.TempDir()
	tmplPath := filepath.Join(root, "headless-login.yaml")
	tmpl := fmt.Sprintf(`id: headless-login
info:
  name: headless-login
  author: test
  severity: info
self-contained: true
headless:
  - steps:
      - action: navigate
        args:
          url: "%s/login"
      - action: waitload
    extractors:
      - type: regex
        name: token
        part: body
        regex:
          - 'tok-[a-z0-9]+'
`, server.URL)
	require.NoError(t, os.WriteFile(tmplPath, []byte(tmpl), 0o600))

	secretPath := filepath.Join(root, "secrets.yaml")
	secret := fmt.Sprintf(`id: headless-login-secret
info:
  name: test
  author: test
  severity: info
dynamic:
  - template: %s
    variables:
      - key: username
        value: test
    type: Header
    domains:
      - "%s"
    headers:
      - key: Authorization
        value: "Bearer {{token}}"
`, tmplPath, u.Host)
	require.NoError(t, os.WriteFile(secretPath, []byte(secret), 0o600))

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Logger = gologger.DefaultLogger
	options.Headless = true
	options.EnableSelfContainedTemplates = true
	options.UseInstalledChrome = true
	options.PageTimeout = 15
	// ProxyFromEnvironment caches the first lookup in the process, and
	// engine.New makes one. Match what TestNewInteractshHTTPClient expects,
	// and keep the local server direct.
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "https_proxy", "no_proxy"} {
		t.Setenv(key, "")
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	options.SecretsFile = []string{secretPath}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Parser = templates.NewParser()
	browser, err := engine.New(options)
	require.NoError(t, err)
	executerOpts.Browser = browser
	t.Cleanup(func() { browser.Close() })

	store, err := GetAuthTmplStore(options, disk.NewCatalog(root), executerOpts)
	require.NoError(t, err)
	provider, err := authprovider.NewAuthProvider(&authprovider.AuthProviderOptions{
		SecretsFiles: []string{secretPath},
		LazyFetchSecret: GetLazyAuthFetchCallback(&AuthLazyFetchOptions{
			TemplateStore: store,
			ExecOpts:      executerOpts,
		}),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = authprovider.Close(provider) })

	done := make(chan error, 1)
	go func() { done <- provider.PreFetchSecrets() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("prefetching a headless login template deadlocked")
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+u.Host+"/", nil)
	require.NoError(t, err)
	for _, strategy := range provider.LookupAddr(u.Host) {
		strategy.Apply(req)
	}
	require.Equal(t, "Bearer tok-abc123", req.Header.Get("Authorization"))
}
