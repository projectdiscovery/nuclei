package frequency

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeTargetIPv6WithoutPort(t *testing.T) {
	require.Equal(t, "[::1]:80", normalizeTarget("http://[::1]"))
	require.Equal(t, "[2001:db8::1]:443", normalizeTarget("https://[2001:db8::1]/x"))
	require.Equal(t, "[::1]:8080", normalizeTarget("http://[::1]:8080"))
	require.Equal(t, "example.com:80", normalizeTarget("http://example.com"))
}
