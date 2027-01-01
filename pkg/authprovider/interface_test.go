package authprovider

import (
	"errors"
	"net/url"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// staticProvider implements AuthProvider without Close, like SDK providers
// written before io.Closer support.
type staticProvider struct{}

func (staticProvider) LookupAddr(string) []authx.AuthStrategy       { return nil }
func (staticProvider) LookupURL(*url.URL) []authx.AuthStrategy      { return nil }
func (staticProvider) LookupURLX(*urlutil.URL) []authx.AuthStrategy { return nil }
func (staticProvider) GetTemplatePaths() []string                   { return nil }
func (staticProvider) PreFetchSecrets() error                       { return nil }

type closingProvider struct {
	staticProvider
	closed int
	err    error
}

func (c *closingProvider) Close() error {
	c.closed++
	return c.err
}

func TestCloseOnlyClosesIOClosers(t *testing.T) {
	var _ AuthProvider = staticProvider{}
	require.NoError(t, Close(staticProvider{}))

	closer := &closingProvider{}
	require.NoError(t, Close(closer))
	require.Equal(t, 1, closer.closed)
}

func TestMultiAuthProviderCloseClosesMembers(t *testing.T) {
	errClose := errors.New("close failed")
	first := &closingProvider{}
	second := &closingProvider{err: errClose}
	multi := NewMultiAuthProvider(first, staticProvider{}, second)

	err := Close(multi)
	require.ErrorIs(t, err, errClose)
	require.Equal(t, 1, first.closed)
	require.Equal(t, 1, second.closed)
}
