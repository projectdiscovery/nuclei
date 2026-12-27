package httpclientpool

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A request that follows redirects under a rate limit takes a slot for every hop
// inside the client, so the client keeps no clock of its own: a fixed clock
// would charge that queueing to the exchange with the host, and room reserved up
// front for hops that never wait would hold the request longer than it needs.
// The caller's deadline is the bound instead, and it moves out by the real wait.
func TestNoChainTimeoutClientKeepsNoClock(t *testing.T) {
	opts := newTestOptions(t, "test-no-chain-timeout")
	opts.Timeout = 10

	bounded := &Configuration{RedirectFlow: FollowAllRedirect}
	client, err := Get(opts, bounded, "bounded.example.com")
	require.NoError(t, err)
	require.NotZero(t, client.HTTPClient.Timeout, "a client with its own clock keeps the http timeout")

	unbounded := &Configuration{RedirectFlow: FollowAllRedirect, NoChainTimeout: true}
	client, err = Get(opts, unbounded, "unbounded.example.com")
	require.NoError(t, err)
	require.Zero(t, client.HTTPClient.Timeout,
		"the caller's deadline is the only chain bound for a request whose redirects queue for slots")
}

// The clock a client keeps is part of its identity: a client built for a chain
// the caller bounds must not be handed to a request that relies on the client's
// own timeout.
func TestNoChainTimeoutIsPartOfTheClientKey(t *testing.T) {
	bounded := &Configuration{RedirectFlow: FollowAllRedirect}
	unbounded := &Configuration{RedirectFlow: FollowAllRedirect, NoChainTimeout: true}

	require.NotEqual(t, bounded.Hash(), unbounded.Hash())
	require.False(t, unbounded.HasStandardOptions())
}
