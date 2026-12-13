package nuclei

import (
	"context"
	"testing"

	pkgtypes "github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// NetworkConfig.TrackError must reach the host errors cache, like -track-error.
func TestWithNetworkConfigTrackError(t *testing.T) {
	ne := &NucleiEngine{opts: pkgtypes.DefaultOptions()}
	ne.Logger = ne.opts.Logger

	err := WithNetworkConfig(NetworkConfig{
		MaxHostError: 50,
		TrackError:   []string{"custom upstream error"},
	})(ne)
	require.NoError(t, err)

	require.Equal(t, []string{"custom upstream error"}, []string(ne.opts.TrackError))
	require.NotNil(t, ne.hostErrCache)
	require.Equal(t, 50, ne.hostErrCache.MaxHostError)
	require.Equal(t, []string{"custom upstream error"}, ne.hostErrCache.TrackError)
}

// Without WithNetworkConfig, the engine builds the host errors cache from its
// options (WithOptions, ...), as the CLI does, instead of a fixed limit of 30.
func TestDefaultHostErrorsCacheUsesOptions(t *testing.T) {
	opts := pkgtypes.DefaultOptions()
	opts.MaxHostError = 100
	opts.TrackError = []string{"custom upstream error"}

	ne, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), WithOptions(opts))
	require.NoError(t, err)
	defer ne.Close()

	require.NotNil(t, ne.hostErrCache)
	require.Equal(t, 100, ne.hostErrCache.MaxHostError)
	require.Equal(t, []string{"custom upstream error"}, ne.hostErrCache.TrackError)
	require.Same(t, ne.hostErrCache, ne.executerOpts.HostErrorsCache)
}

// The CLI raises max-host-error to the template concurrency; the SDK default
// cache does the same.
func TestDefaultHostErrorsCacheRaisedToConcurrency(t *testing.T) {
	opts := pkgtypes.DefaultOptions()
	opts.MaxHostError = 5
	opts.TemplateThreads = 40

	ne, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), WithOptions(opts))
	require.NoError(t, err)
	defer ne.Close()

	require.NotNil(t, ne.hostErrCache)
	require.Equal(t, 40, ne.hostErrCache.MaxHostError)
}
