package utils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestProbeVerifiedURL checks the -verify-tls probe: https with a certificate
// that verifies is the result, an untrusted certificate gives none, and a host
// that serves only plain http gives none, as there is no http fallback.
func TestProbeVerifiedURL(t *testing.T) {
	var plainRequests int
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsServer.Close()
	plainServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainRequests++ }))
	defer plainServer.Close()

	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	trusting := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}}
	verifying := &http.Client{Transport: &http.Transport{}}

	tlsHost := strings.TrimPrefix(tlsServer.URL, "https://")
	require.Equal(t, "https://"+tlsHost, ProbeVerifiedURLWithContext(context.Background(), tlsHost, trusting, 0))
	require.Empty(t, ProbeVerifiedURLWithContext(context.Background(), tlsHost, verifying, 0), "an untrusted certificate is no probe result")

	plainHost := strings.TrimPrefix(plainServer.URL, "http://")
	require.Empty(t, ProbeVerifiedURLWithContext(context.Background(), plainHost, trusting, 0), "no fallback to plain http")
	require.Zero(t, plainRequests, "plain http is never requested")

	checker := GetVerifiedInputLivenessChecker(trusting, 0)
	probed, err := checker.ProbeURL(tlsHost)
	require.NoError(t, err)
	require.Equal(t, "https://"+tlsHost, probed)
}

// TestProbeVerifiedURLDoesNotFollowRedirects checks that an https response
// redirecting to plain http is the probe result and the plain http location is
// never requested, whatever the client's redirect policy.
func TestProbeVerifiedURLDoesNotFollowRedirects(t *testing.T) {
	var plainRequests int
	plainServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainRequests++ }))
	defer plainServer.Close()
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainServer.URL, http.StatusFound)
	}))
	defer tlsServer.Close()

	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	following := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}}

	tlsHost := strings.TrimPrefix(tlsServer.URL, "https://")
	require.Equal(t, "https://"+tlsHost, ProbeVerifiedURLWithContext(context.Background(), tlsHost, following, 0))
	require.Zero(t, plainRequests, "the redirect to plain http is not followed")
	require.Nil(t, following.CheckRedirect, "the caller's client is left unchanged")
}

// flakyTransport fails its first failures round trips, then hands the rest to
// base, and counts them all.
type flakyTransport struct {
	base     http.RoundTripper
	failures int
	calls    int
}

func (f *flakyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls++
	if f.calls <= f.failures {
		return nil, io.ErrUnexpectedEOF
	}
	return f.base.RoundTrip(req)
}

// TestProbeVerifiedURLRetries checks that a transient failure is retried up to
// -retries, and that a certificate that does not verify is not retried.
func TestProbeVerifiedURLRetries(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	trustingTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}}
	tlsHost := strings.TrimPrefix(tlsServer.URL, "https://")

	flaky := &flakyTransport{base: trustingTransport, failures: 1}
	require.Empty(t, ProbeVerifiedURLWithContext(context.Background(), tlsHost, &http.Client{Transport: flaky}, 0), "no retries: the failure is the result")

	flaky = &flakyTransport{base: trustingTransport, failures: 1}
	require.Equal(t, "https://"+tlsHost, ProbeVerifiedURLWithContext(context.Background(), tlsHost, &http.Client{Transport: flaky}, 1), "one retry gets past one failure")
	require.Equal(t, 2, flaky.calls)

	untrusted := &flakyTransport{base: &http.Transport{}}
	require.Empty(t, ProbeVerifiedURLWithContext(context.Background(), tlsHost, &http.Client{Transport: untrusted}, 3))
	require.Equal(t, 1, untrusted.calls, "a certificate that does not verify is not retried")
}
