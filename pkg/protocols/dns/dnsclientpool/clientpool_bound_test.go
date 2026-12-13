package dnsclientpool

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// resetPool gives the test a cache of its own and puts the previous one back.
func resetPool(t *testing.T) {
	t.Helper()
	previous := clientPool
	clientPool = nil
	t.Cleanup(func() { clientPool = previous })
}

// resolverConfig returns a distinct resolver list for an index.
func resolverConfig(index int) []string {
	return []string{
		"192.0.2." + strconv.Itoa(index%250) + ":53",
		"198.51.100." + strconv.Itoa(index) + ":53",
	}
}

// A template can name its resolvers per target, and every distinct resolver
// list gets a client that keeps its own resolver connection pools. The cache
// has to stop growing at a ceiling instead of keeping one client per target.
func TestClientPoolStaysBounded(t *testing.T) {
	resetPool(t)
	options := &types.Options{}

	for index := range maxPooledClients * 3 {
		_, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(index)})
		require.NoError(t, err)
	}

	require.LessOrEqual(t, cache().size(), maxPooledClients, "the client cache grew past its ceiling")
}

// The cache drops the least recently used client, and a client a request is
// still using is not the one it drops.
func TestClientPoolKeepsTheRecentlyUsedClient(t *testing.T) {
	resetPool(t)
	options := &types.Options{}

	oldest, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(0)})
	require.NoError(t, err)
	second, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(1)})
	require.NoError(t, err)

	for index := 2; index < maxPooledClients; index++ {
		_, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(index)})
		require.NoError(t, err)
	}
	// the oldest client is used again, so the second one is now the oldest.
	again, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(0)})
	require.NoError(t, err)
	require.Same(t, oldest, again)

	// one client past the ceiling drops exactly one: the second one.
	_, err = Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(maxPooledClients)})
	require.NoError(t, err)

	kept, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(0)})
	require.NoError(t, err)
	require.Same(t, oldest, kept, "the client in use was dropped")

	dropped, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(1)})
	require.NoError(t, err)
	require.NotSame(t, second, dropped, "the least recently used client was not dropped")
	require.LessOrEqual(t, cache().size(), maxPooledClients)
}

// The scan's own client is pinned, so it is never dropped, and the clients
// around it are still dropped to keep the cache at its ceiling.
func TestClientPoolDropsPastThePinnedClient(t *testing.T) {
	resetPool(t)
	options := &types.Options{}

	pinnedResolvers := resolverConfig(0)
	pinned, err := Get(options, &Configuration{Retries: 2, Resolvers: pinnedResolvers})
	require.NoError(t, err)
	cache().pin(appendProxyKey((&Configuration{Retries: 2, Resolvers: pinnedResolvers}).Hash()+"|"+pinnedResolvers[0]+","+pinnedResolvers[1], ""))

	for index := 1; index < maxPooledClients*3; index++ {
		_, err := Get(options, &Configuration{Retries: 2, Resolvers: resolverConfig(index)})
		require.NoError(t, err)
	}

	require.LessOrEqual(t, cache().size(), maxPooledClients+1, "the cache grew past its ceiling next to the pinned client")

	kept, err := Get(options, &Configuration{Retries: 2, Resolvers: pinnedResolvers})
	require.NoError(t, err)
	require.Same(t, pinned, kept, "the pinned client was dropped")
}
