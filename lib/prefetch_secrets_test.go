package nuclei

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

type prefetchCounter struct{ calls atomic.Int32 }

func (p *prefetchCounter) LookupAddr(string) []authx.AuthStrategy       { return nil }
func (p *prefetchCounter) LookupURL(*url.URL) []authx.AuthStrategy      { return nil }
func (p *prefetchCounter) LookupURLX(*urlutil.URL) []authx.AuthStrategy { return nil }
func (p *prefetchCounter) GetTemplatePaths() []string                   { return nil }
func (p *prefetchCounter) PreFetchSecrets() error                       { p.calls.Add(1); return nil }

// Secrets are prefetched before the scan even without PreFetchSecrets, so no
// request goes out before the login flow completes (#6592).
func TestEngineAlwaysPrefetchesSecrets(t *testing.T) {
	for name, prefetch := range map[string]bool{"default": false, "requested": true} {
		t.Run(name, func(t *testing.T) {
			p := &prefetchCounter{}
			ne, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), WithAuthProvider(p),
				func(e *NucleiEngine) error { e.opts.PreFetchSecrets = prefetch; return nil })
			require.NoError(t, err)
			defer ne.Close()
			require.Equal(t, int32(1), p.calls.Load())
		})
	}
}
