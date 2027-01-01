package pdcp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/gologger"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// The API key and team id must not follow a redirect from the cloud server
// to another host.
func TestUploadKeepsCredentialsOnTheServerHost(t *testing.T) {
	var otherKey, otherTeam atomic.Value
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherKey.Store(r.Header.Get(pdcpauth.ApiKeyHeaderName))
		otherTeam.Store(r.Header.Get(teamIDHeader))
		_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
	}))
	t.Cleanup(other.Close)
	_, otherPort, err := net.SplitHostPort(other.Listener.Addr().String())
	require.NoError(t, err)

	var originKey, originTeam atomic.Value
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originKey.Store(r.Header.Get(pdcpauth.ApiKeyHeaderName))
		originTeam.Store(r.Header.Get(teamIDHeader))
		// example.com is in the httptest certificate, so only the redirect
		// policy decides what the other server receives
		http.Redirect(w, r, "https://example.com:"+otherPort+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(origin.Close)

	creds := &pdcpauth.PDCPCredentials{APIKey: "test-key", Server: origin.URL}
	u, err := NewUploadWriter(context.Background(), gologger.DefaultLogger, creds)
	require.NoError(t, err)
	t.Cleanup(u.Close)
	u.SetTeamID("test-team")

	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	transport, ok := u.client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	transport.Proxy = nil
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "example.com:") {
			addr = other.Listener.Addr().String()
		}
		return dialer.DialContext(ctx, network, addr)
	}

	require.NoError(t, u.upload([]byte("{}\n")))
	require.Equal(t, "test-key", originKey.Load(), "the server host must receive the API key")
	require.Equal(t, "test-team", originTeam.Load(), "the server host must receive the team id")
	require.NotNil(t, otherKey.Load(), "the redirect should reach the other host")
	require.Empty(t, otherKey.Load(), "the other host must not receive the API key")
	require.Empty(t, otherTeam.Load(), "the other host must not receive the team id")
}
