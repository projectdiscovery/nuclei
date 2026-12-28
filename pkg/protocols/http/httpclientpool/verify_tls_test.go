package httpclientpool

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestVerifyTLS checks -verify-tls: a server whose certificate does not chain
// to the system roots is refused with it, and read without it (the default).
func TestVerifyTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	opts := newTestOptions(t, "test-verify-tls-off")
	client, err := Get(opts, &Configuration{}, "verify-tls-off")
	require.NoError(t, err)
	resp, err := client.Get(server.URL)
	require.NoError(t, err, "without -verify-tls the certificate is not checked")
	_ = resp.Body.Close()

	opts = newTestOptions(t, "test-verify-tls-on")
	opts.VerifyTLS = true
	client, err = Get(opts, &Configuration{}, "verify-tls-on")
	require.NoError(t, err)
	_, err = client.Get(server.URL)
	require.Error(t, err, "with -verify-tls an untrusted certificate is refused")
	require.Contains(t, err.Error(), "could not verify tls certificate")
}
