package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hoststop"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// A target skipped because a host stop rule stopped it names the rule; any
// other skipped target is unresponsive.
func TestSkipErrorNamesTheHostStopRule(t *testing.T) {
	stopCache := hoststop.New(hosterrorscache.New(1, hosterrorscache.DefaultMaxHostsCount, nil), nil)
	engine := New(types.DefaultOptions())
	engine.SetExecuterOptions(&protocols.ExecutorOptions{HostErrorsCache: stopCache})

	blocked := contextargs.NewWithInput(context.Background(), "https://blocked.example")
	stopCache.Stop(blocked, "cloudflare-challenge")
	require.Equal(t, `host was skipped as a response matched host stop rule "cloudflare-challenge"`, engine.skipError(blocked))

	other := contextargs.NewWithInput(context.Background(), "https://other.example")
	require.Equal(t, hosterrorscache.ErrUnresponsiveHost.Error(), engine.skipError(other))
	require.Equal(t, hosterrorscache.ErrUnresponsiveHost.Error(), engine.skipError(nil))
}
