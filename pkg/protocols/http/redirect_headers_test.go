package http

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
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

	generated := &generatedRequest{request: req}
	request := &Request{
		customHeaders: map[string]string{"X-CLI-Header": "from-cli"},
		options:       &protocols.ExecutorOptions{},
	}
	request.setCustomHeaders(generated)
	generated.ApplyAuth(testHeaderAuthProvider{strategies: []authx.AuthStrategy{
		authx.NewHeadersAuthStrategy(&authx.Secret{Headers: []authx.KV{
			{Key: "X-API-Key", Value: "from-secret"},
			{Key: "X-Other-Secret", Value: "secret"},
		}}),
	}})
	generated.attachRedirectSensitiveHeaders()

	require.Contains(t, generated.redirectSensitiveHeaders, "x-cli-header")
	require.Contains(t, generated.redirectSensitiveHeaders, "x-api-key")
	require.Contains(t, generated.redirectSensitiveHeaders, "x-other-secret")
	require.NotContains(t, generated.redirectSensitiveHeaders, "x-template")
}
