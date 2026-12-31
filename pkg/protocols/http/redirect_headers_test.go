package http

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

type testHeaderAuthProvider struct {
	strategies []authx.AuthStrategy
}

func (p testHeaderAuthProvider) LookupAddr(string) []authx.AuthStrategy       { return p.strategies }
func (p testHeaderAuthProvider) LookupURL(*url.URL) []authx.AuthStrategy      { return p.strategies }
func (p testHeaderAuthProvider) LookupURLX(*urlutil.URL) []authx.AuthStrategy { return p.strategies }
func (p testHeaderAuthProvider) GetTemplatePaths() []string                   { return nil }
func (p testHeaderAuthProvider) PreFetchSecrets() error                       { return nil }

func TestApplyAuthAndCustomHeadersAreMarkedForRedirect(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/start", nil)
	require.NoError(t, err)
	req.Header.Set("X-Template", "keep")
	req.Header.Set("X-API-Key", "old-template-value")
	req.Header.Set("X-Secret-Dup", "same-value")
	req.Header.Set("Cookie", "template=keep")
	req.Header["x-probe"] = []string{"one"}
	req.Header["X-Probe"] = []string{"two"}

	generated := &generatedRequest{request: req}
	request := &Request{
		customHeaders: map[string]string{"X-CLI-Header": "from-cli", "User-Agent": "custom-agent"},
		options:       &protocols.ExecutorOptions{},
	}
	request.setCustomHeaders(generated)
	generated.ApplyAuth(testHeaderAuthProvider{strategies: []authx.AuthStrategy{
		authx.NewHeadersAuthStrategy(&authx.Secret{Headers: []authx.KV{
			{Key: "X-API-Key", Value: "from-secret"},
			{Key: "X-Other-Secret", Value: "secret"},
			{Key: "X-Secret-Dup", Value: "same-value"},
		}}),
		authx.NewCookiesAuthStrategy(&authx.Secret{Cookies: []authx.Cookie{{Key: "session", Value: "from-secret"}}}),
		authx.NewQueryAuthStrategy(&authx.Secret{Params: []authx.KV{{Key: "api_key", Value: "from-secret"}}}),
	}})
	generated.attachRedirectSensitiveHeaders()

	require.Contains(t, generated.redirectSensitiveHeaders, "x-cli-header")
	require.NotContains(t, generated.redirectSensitiveHeaders, "x-api-key", "secret headers must use separate provenance")
	require.NotContains(t, generated.redirectSensitiveHeaders, "cookie", "secret cookies must use cookie-name provenance")
	require.Contains(t, generated.redirectSecretHeaders, "x-api-key")
	require.Contains(t, generated.redirectSecretHeaders, "x-other-secret")
	require.Contains(t, generated.redirectSecretHeaders, "x-secret-dup", "a secrets header is tracked even when its value matches the template")
	require.Contains(t, generated.redirectSecretHeaders, "cookie")
	require.Contains(t, generated.redirectSecretCookies, "session")
	require.Contains(t, generated.redirectSecretQueryParams, "api_key", "query auth parameters must be tracked for Referer scrubbing")
	require.NotContains(t, generated.redirectSecretCookies, "template", "template cookies are not secret credentials")
	require.NotContains(t, generated.redirectSensitiveHeaders, "x-template")
	require.NotContains(t, generated.redirectSensitiveHeaders, "x-probe", "template-only headers must stay unmarked")
	require.NotContains(t, generated.redirectSensitiveHeaders, "user-agent", "non-secret presentation headers are not credentials")
	require.NotContains(t, generated.redirectSensitiveHeaders, "X-Probe", "case variants of template-only headers must stay unmarked")

	// No strategies means no marked headers, even when the template carries
	// differently cased keys in its header map.
	plain, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/start", nil)
	require.NoError(t, err)
	plain.Header["x-probe"] = []string{"one"}
	plain.Header["X-Probe"] = []string{"two"}
	plainGenerated := &generatedRequest{request: plain}
	plainGenerated.ApplyAuth(testHeaderAuthProvider{})
	require.NotContains(t, plainGenerated.redirectSensitiveHeaders, "x-probe")
	require.NotContains(t, plainGenerated.redirectSensitiveHeaders, "X-Probe")
}

func TestSetCustomHeadersHostIsCaseInsensitive(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://untrusted.test/start", nil)
	require.NoError(t, err)
	generated := &generatedRequest{request: req}
	request := &Request{
		customHeaders: map[string]string{"host": "trusted.test"},
		options:       &protocols.ExecutorOptions{},
	}
	request.setCustomHeaders(generated)

	require.Equal(t, "trusted.test", req.Host, "a lowercase -H host must override req.Host")
	require.Empty(t, req.Header["host"], "the CLI host must not remain as a duplicate header") //nolint:staticcheck // the old code stored this noncanonical key
	require.Contains(t, generated.redirectSensitiveHeaders, "host")
}

func TestSkipSecretFileDoesNotAttachRedirectProvider(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/start", nil)
	require.NoError(t, err)
	provider := testHeaderAuthProvider{}
	generated := &generatedRequest{request: req, original: &Request{options: &protocols.ExecutorOptions{AuthProvider: provider}}}
	generated.attachRedirectSensitiveHeaders()
	require.NotNil(t, httpclientpool.RedirectAuthProvider(req))

	skippedReq, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com/start", nil)
	require.NoError(t, err)
	skipped := &generatedRequest{request: skippedReq, original: &Request{SkipSecretFile: true, options: &protocols.ExecutorOptions{AuthProvider: provider}}}
	skipped.attachRedirectSensitiveHeaders()
	require.Nil(t, httpclientpool.RedirectAuthProvider(skippedReq))
}
