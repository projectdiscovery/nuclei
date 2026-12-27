package protocols

import (
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"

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
