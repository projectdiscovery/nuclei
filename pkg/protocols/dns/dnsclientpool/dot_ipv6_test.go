package dnsclientpool

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseDotResolverBracketedIPv6WithoutPort(t *testing.T) {
	got, ok := parseDotResolver("dot:[2606:4700:4700::1111]")
	require.True(t, ok)
	require.Equal(t, "[2606:4700:4700::1111]:853", got.dot)

	got, ok = parseDotResolver("dot:[2606:4700:4700::1111]:853")
	require.True(t, ok)
	require.Equal(t, "[2606:4700:4700::1111]:853", got.dot)
}
