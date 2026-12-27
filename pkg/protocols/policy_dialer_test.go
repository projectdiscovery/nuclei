package protocols

import (
	"context"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"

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
}
