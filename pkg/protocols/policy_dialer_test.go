package protocols

import (
	"context"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// TestPolicyDialerKeepsTheDefaultForAScanWithAddressPolicy guards the dialer a
// protocol is handed: an embedder's dialer has no deny list, so a scan that
// excludes targets or restricts local network access keeps the default dialer,
// whose policy refuses those addresses.
func TestPolicyDialerKeepsTheDefaultForAScanWithAddressPolicy(t *testing.T) {
	custom := &fastdialer.Dialer{}

	require.Nil(t, (&ExecutorOptions{}).PolicyDialer(), "no dialer was handed in")
	require.Same(t, custom, (&ExecutorOptions{CustomFastdialer: custom}).PolicyDialer(), "a scan with no policy of its own keeps the dialer it was given")
	require.Nil(t, (&ExecutorOptions{
		CustomFastdialer: custom,
		Options:          &types.Options{ExcludeTargets: []string{"10.0.0.0/8"}},
	}).PolicyDialer(), "an excluded target would reach the embedder's dialer")
	require.Nil(t, (&ExecutorOptions{
		CustomFastdialer: custom,
		Options:          &types.Options{RestrictLocalNetworkAccess: true},
	}).PolicyDialer(), "a restricted scan would reach the embedder's dialer")
}

// TestCheckDialAddressRefusesADeniedAddressThroughACustomDialer guards the hole
// the policy dialer exists to close. A dialer handed in by an embedder carries no
// deny list, so a scan with -exclude or -restrict-local-network-access checks the
// address itself: the literal IP is refused, and an address the policy allows is
// pinned in the context so the dial reaches the address that was checked.
func TestCheckDialAddressRefusesADeniedAddressThroughACustomDialer(t *testing.T) {
	const executionID = "policy-dialer-custom-test"
	options := &types.Options{ExecutionId: executionID, ExcludeTargets: []string{"10.0.0.0/8"}}
	require.NoError(t, protocolstate.Init(options))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	custom := &fastdialer.Dialer{}
	executerOpts := &ExecutorOptions{CustomFastdialer: custom, Options: options}
	require.Same(t, custom, executerOpts.CheckedDialer(), "a protocol that checks each address keeps the dialer it was given")

	_, err := executerOpts.CheckDialAddress(context.Background(), "10.0.0.5:443")
	require.ErrorContains(t, err, "refused by the scan's network policy")

	dialCtx, err := executerOpts.CheckDialAddress(context.Background(), "93.184.216.34:443")
	require.NoError(t, err)
	require.Equal(t, "93.184.216.34", dialCtx.Value(fastdialer.IP), "the checked address is the one the dial reaches")

	// a scan with no policy of its own dials as before
	unchecked := &ExecutorOptions{CustomFastdialer: custom, Options: &types.Options{}}
	dialCtx, err = unchecked.CheckDialAddress(context.Background(), "10.0.0.5:443")
	require.NoError(t, err)
	require.Nil(t, dialCtx.Value(fastdialer.IP))

	// a target that pins its own address keeps it, and a pinned address the
	// policy refuses is refused
	pinned := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://pinned.test", CustomIP: "93.184.216.34"})
	dialCtx, err = executerOpts.CheckDialAddress(pinned, "pinned.test:443")
	require.NoError(t, err)
	require.Equal(t, "93.184.216.34", dialCtx.Value(fastdialer.IP), "the target's own address is the one the dial reaches")

	refused := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://pinned.test", CustomIP: "10.0.0.5"})
	_, err = executerOpts.CheckDialAddress(refused, "pinned.test:443")
	require.ErrorContains(t, err, "refused by the scan's network policy")
}

// TestCheckDialAddressRefusesAnExcludedHostname guards the name itself: an
// excluded host name has to be refused whatever it resolves to, because the
// address it resolves to can be one the policy allows.
func TestCheckDialAddressRefusesAnExcludedHostname(t *testing.T) {
	const executionID = "policy-dialer-excluded-host-test"
	options := &types.Options{ExecutionId: executionID, ExcludeTargets: []string{"excluded.test"}}
	require.NoError(t, protocolstate.Init(options))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	executerOpts := &ExecutorOptions{CustomFastdialer: &fastdialer.Dialer{}, Options: options}

	_, err := executerOpts.CheckDialAddress(context.Background(), "excluded.test:443")
	require.ErrorContains(t, err, "refused by the scan's network policy")
}

// TestCheckDialAddressRefusesANameValuedCustomIP guards the pin itself: an
// embedder can set MetaInput.CustomIP to a name, and pinning a name would let the
// dialer resolve it again, to an address the policy never checked.
func TestCheckDialAddressRefusesANameValuedCustomIP(t *testing.T) {
	const executionID = "policy-dialer-named-pin-test"
	options := &types.Options{ExecutionId: executionID, ExcludeTargets: []string{"10.0.0.0/8"}}
	require.NoError(t, protocolstate.Init(options))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	executerOpts := &ExecutorOptions{CustomFastdialer: &fastdialer.Dialer{}, Options: options}
	pinned := contextargs.WithCustomIP(context.Background(), &contextargs.MetaInput{Input: "https://pinned.test", CustomIP: "other.test"})

	_, err := executerOpts.CheckDialAddress(pinned, "pinned.test:443")
	require.ErrorContains(t, err, "is not an IP address")
}

// TestAllowedResolvedAddressChecksEveryResolvedAddress guards the hole a host
// name opens in the address policy: the dialer resolves the name, so the address
// that reaches the network has to be one the policy allows. A name that resolves
// only to refused addresses reaches nothing, and a name that resolves to one
// refused and one allowed address reaches the allowed one.
func TestAllowedResolvedAddressChecksEveryResolvedAddress(t *testing.T) {
	const executionID = "policy-dialer-resolved-test"
	options := &types.Options{ExecutionId: executionID, ExcludeTargets: []string{"10.0.0.0/8"}}
	require.NoError(t, protocolstate.Init(options))
	t.Cleanup(func() { protocolstate.Close(executionID) })

	_, ok := allowedResolvedAddress(executionID, []string{"10.0.0.5"}, nil)
	require.False(t, ok, "an address the policy refuses was pinned")

	address, ok := allowedResolvedAddress(executionID, []string{"93.184.216.34"}, nil)
	require.True(t, ok)
	require.Equal(t, "93.184.216.34", address)

	address, ok = allowedResolvedAddress(executionID, []string{"10.0.0.5"}, []string{"2606:2800:220:1:248:1893:25c8:1946"})
	require.True(t, ok, "a refused IPv4 answer hid an allowed IPv6 one")
	require.Equal(t, "2606:2800:220:1:248:1893:25c8:1946", address)
}
