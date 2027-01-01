package utils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	require.Equal(t, "https://"+tlsHost, ProbeVerifiedURLWithContext(context.Background(), tlsHost, trusting))
	require.Empty(t, ProbeVerifiedURLWithContext(context.Background(), tlsHost, verifying), "an untrusted certificate is no probe result")

	plainHost := strings.TrimPrefix(plainServer.URL, "http://")
	require.Empty(t, ProbeVerifiedURLWithContext(context.Background(), plainHost, trusting), "no fallback to plain http")
	require.Zero(t, plainRequests, "plain http is never requested")

	checker := GetVerifiedInputLivenessChecker(trusting)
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
	require.Equal(t, "https://"+tlsHost, ProbeVerifiedURLWithContext(context.Background(), tlsHost, following))
	require.Zero(t, plainRequests, "the redirect to plain http is not followed")
	require.Nil(t, following.CheckRedirect, "the caller's client is left unchanged")
}
