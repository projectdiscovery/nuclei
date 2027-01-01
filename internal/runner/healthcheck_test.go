package runner

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

func TestAppendPDCPHealthCheckSkippedWithoutCreds(t *testing.T) {
	var b strings.Builder
	appendPDCPHealthCheck(&b, func() (*pdcpauth.PDCPCredentials, error) {
		return nil, pdcpauth.ErrNoCreds
	}, func(key, server, tool string) (*pdcpauth.PDCPCredentials, error) {
		t.Fatal("validate should not be called")
		return nil, nil
	})
	require.Empty(t, b.String())
}

func TestAppendPDCPHealthCheckOk(t *testing.T) {
	var b strings.Builder
	appendPDCPHealthCheck(&b, func() (*pdcpauth.PDCPCredentials, error) {
		return &pdcpauth.PDCPCredentials{APIKey: "key", Server: "https://api.example"}, nil
	}, func(key, server, tool string) (*pdcpauth.PDCPCredentials, error) {
		require.Equal(t, "key", key)
		require.Equal(t, "https://api.example", server)
		require.Equal(t, config.BinaryName, tool)
		return &pdcpauth.PDCPCredentials{Username: "alice", Email: "a@b.c", APIKey: key, Server: server}, nil
	})
	require.Equal(t, "PDCP API (https://api.example) => Ok\n", b.String())
}

func TestAppendPDCPHealthCheckKo(t *testing.T) {
	var b strings.Builder
	appendPDCPHealthCheck(&b, func() (*pdcpauth.PDCPCredentials, error) {
		return &pdcpauth.PDCPCredentials{APIKey: "bad", Server: "https://api.example"}, nil
	}, func(key, server, tool string) (*pdcpauth.PDCPCredentials, error) {
		return nil, errors.New("invalid status code: 401")
	})
	require.Equal(t, "PDCP API (https://api.example) => Ko (invalid status code: 401)\n", b.String())
}

func TestAppendPDCPHealthCheckCredsError(t *testing.T) {
	var b strings.Builder
	appendPDCPHealthCheck(&b, func() (*pdcpauth.PDCPCredentials, error) {
		return nil, errors.New("yaml: unknown anchor 'sensitive-token' referenced")
	}, func(key, server, tool string) (*pdcpauth.PDCPCredentials, error) {
		t.Fatal("validate should not be called")
		return nil, nil
	})
	require.Equal(t, "PDCP API => Ko (could not load credentials)\n", b.String())
	require.NotContains(t, b.String(), "sensitive-token")
}

func TestAppendPDCPHealthCheckInvalidResponse(t *testing.T) {
	var b strings.Builder
	appendPDCPHealthCheck(&b, func() (*pdcpauth.PDCPCredentials, error) {
		return &pdcpauth.PDCPCredentials{APIKey: "key", Server: "https://api.example"}, nil
	}, func(key, server, tool string) (*pdcpauth.PDCPCredentials, error) {
		return nil, errors.New(`invalid response from server got {"username":"alice"}`)
	})
	require.Equal(t, "PDCP API (https://api.example) => Ko (invalid response from server)\n", b.String())
	require.NotContains(t, b.String(), "alice")
}

func TestAppendPDCPHealthCheckNetworkError(t *testing.T) {
	err := fmt.Errorf("request failed: %w", &url.Error{
		Op:  "Get",
		URL: "https://api.example",
		Err: errors.New("connection refused"),
	})
	var b strings.Builder
	appendPDCPHealthCheck(&b, func() (*pdcpauth.PDCPCredentials, error) {
		return &pdcpauth.PDCPCredentials{APIKey: "key", Server: "https://api.example"}, nil
	}, func(key, server, tool string) (*pdcpauth.PDCPCredentials, error) {
		return nil, err
	})
	require.Equal(t, "PDCP API (https://api.example) => Ko ("+err.Error()+")\n", b.String())
}
