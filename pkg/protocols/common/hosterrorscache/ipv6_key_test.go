package hosterrorscache

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeCacheValueIPv6WithoutPort(t *testing.T) {
	c := New(30, 1000, nil)
	require.Equal(t, "[::1]:80", c.NormalizeCacheValue("http://[::1]"))
	require.Equal(t, "[2001:db8::1]:443", c.NormalizeCacheValue("https://[2001:db8::1]/path"))
	require.Equal(t, "[::1]:8080", c.NormalizeCacheValue("http://[::1]:8080"))
	require.Equal(t, "example.com:80", c.NormalizeCacheValue("http://example.com"))
}
