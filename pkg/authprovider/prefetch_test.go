package authprovider

import (
	"net/url"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

type prefetchCounter struct{ calls int }

func (p *prefetchCounter) LookupAddr(string) []authx.AuthStrategy       { return nil }
func (p *prefetchCounter) LookupURL(*url.URL) []authx.AuthStrategy      { return nil }
func (p *prefetchCounter) LookupURLX(*urlutil.URL) []authx.AuthStrategy { return nil }
func (p *prefetchCounter) GetTemplatePaths() []string                   { return nil }
func (p *prefetchCounter) PreFetchSecrets() error                       { p.calls++; return nil }

func TestPreFetchIfRequested(t *testing.T) {
	p := &prefetchCounter{}

	ran, err := PreFetchIfRequested(p, false)
	require.NoError(t, err)
	require.False(t, ran)
	require.Zero(t, p.calls, "secrets must stay lazy without -prefetch-secrets")

	ran, err = PreFetchIfRequested(p, true)
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, 1, p.calls)

	ran, err = PreFetchIfRequested(nil, true)
	require.NoError(t, err)
	require.False(t, ran)
}
