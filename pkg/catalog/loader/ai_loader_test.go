package loader

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func newAITemplateServer(t *testing.T, templateID string, gotKey *atomic.Value) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("X-Api-Key"))
		_ = json.NewEncoder(w).Encode(map[string]string{
			"completion":  "id: test\n",
			"template_id": templateID,
		})
	}))
	t.Cleanup(srv.Close)

	oldEndpoint, oldClient := aiTemplateGeneratorAPIEndpoint, aiTemplateHTTPClient
	t.Cleanup(func() { aiTemplateGeneratorAPIEndpoint, aiTemplateHTTPClient = oldEndpoint, oldClient })
	aiTemplateGeneratorAPIEndpoint = srv.URL
	t.Setenv("PDCP_API_KEY", "test-key")
	if templateID != "" {
		// Trust the test certificate, to check the template_id only.
		aiTemplateHTTPClient = srv.Client()
	}
}

func TestAITemplateVerifiesTLS(t *testing.T) {
	var gotKey atomic.Value
	newAITemplateServer(t, "", &gotKey)

	_, _, err := generateAITemplate("check for exposed admin panels")
	require.ErrorContains(t, err, "certificate")
	require.Nil(t, gotKey.Load(), "the API key went to an untrusted server")
}

func TestAITemplateRejectsUnsafeID(t *testing.T) {
	for _, id := range []string{"../../.config/nuclei/config", "a/b", `a\b`, "a.b", "a b"} {
		var gotKey atomic.Value
		newAITemplateServer(t, id, &gotKey)
		_, _, err := generateAITemplate("check for exposed admin panels")
		require.Error(t, err, id)
	}

	var gotKey atomic.Value
	newAITemplateServer(t, "Abc-123_x", &gotKey)
	_, templateID, err := generateAITemplate("check for exposed admin panels")
	require.NoError(t, err)
	require.Equal(t, "Abc-123_x", templateID)
}

// The AI template request carries the PDCP API key: the server it is sent to
// must receive it, and a redirect to another host must not.
func TestAITemplateKeepsKeyOnTheServerHost(t *testing.T) {
	var otherKey atomic.Value
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherKey.Store(r.Header.Get("X-Api-Key"))
		_ = json.NewEncoder(w).Encode(map[string]string{"completion": "id: test\n", "template_id": "abcdefghij0123456789"})
	}))
	t.Cleanup(other.Close)
	_, otherPort, err := net.SplitHostPort(other.Listener.Addr().String())
	require.NoError(t, err)

	var originKey atomic.Value
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originKey.Store(r.Header.Get("X-Api-Key"))
		// example.com is in the httptest certificate and is dialled to the
		// other server below, so only the redirect policy decides what it gets
		http.Redirect(w, r, "https://example.com:"+otherPort+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(origin.Close)

	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	dialer := &net.Dialer{}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "example.com:") {
				addr = other.Listener.Addr().String()
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)

	oldEndpoint, oldClient := aiTemplateGeneratorAPIEndpoint, aiTemplateHTTPClient
	t.Cleanup(func() { aiTemplateGeneratorAPIEndpoint, aiTemplateHTTPClient = oldEndpoint, oldClient })
	require.NotNil(t, oldClient.CheckRedirect, "the AI template client must have a redirect policy")
	aiTemplateGeneratorAPIEndpoint = origin.URL
	aiTemplateHTTPClient = &http.Client{Transport: transport, CheckRedirect: oldClient.CheckRedirect}
	t.Setenv("PDCP_API_KEY", "test-key")

	_, _, err = generateAITemplate("check for exposed admin panels")
	require.NoError(t, err)
	require.Equal(t, "test-key", originKey.Load(), "the server host must receive the API key")
	require.NotNil(t, otherKey.Load(), "the redirect should reach the other host")
	require.Empty(t, otherKey.Load(), "the other host must not receive the API key")
}
