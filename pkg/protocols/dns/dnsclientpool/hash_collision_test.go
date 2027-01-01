package dnsclientpool

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestConfigurationHashDoesNotCollideAcrossBoundaries(t *testing.T) {
	a := &Configuration{Retries: 1, Resolvers: []string{"doh:https://a.example/dns", "doh:https://b.example/dns"}}
	b := &Configuration{Retries: 1, Resolvers: []string{"doh:https://a.example/dnsdoh:https://b.example/dns"}}
	require.NotEqual(t, a.Hash(), b.Hash())

	c := &Configuration{Retries: 1, Resolvers: []string{"udp:1.1.1.1:53"}, Proxy: "socks5://p"}
	d := &Configuration{Retries: 1, Resolvers: []string{"udp:1.1.1.1:53psocks5://p"}}
	require.NotEqual(t, c.Hash(), d.Hash())
}

func TestGetPolicyClientSeparatesAmbiguousResolverLists(t *testing.T) {
	opts := &types.Options{ExecutionId: "dns-hash-collision-test"}
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

	c1, err := Get(opts, &Configuration{
		Retries:   1,
		Resolvers: []string{"doh:https://a.example/dns", "doh:https://b.example/dns"},
	})
	require.NoError(t, err)
	c2, err := Get(opts, &Configuration{
		Retries:   1,
		Resolvers: []string{"doh:https://a.example/dnsdoh:https://b.example/dns"},
	})
	require.NoError(t, err)
	require.NotSame(t, c1, c2)
}


func TestResolverListKeyDoesNotCollideOnComma(t *testing.T) {
	require.NotEqual(t,
		resolverListKey([]string{"1.1.1.1:53", "8.8.8.8:53"}),
		resolverListKey([]string{"1.1.1.1:53,8.8.8.8:53"}),
	)
}
