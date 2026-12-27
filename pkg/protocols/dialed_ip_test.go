package protocols

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

type stubDialedIP struct {
	ip string
}

func (s stubDialedIP) GetDialedIP(string) string { return s.ip }

type stubConn struct {
	net.Conn
	remote net.Addr
}

func (s stubConn) RemoteAddr() net.Addr { return s.remote }

// TestDialedIPOrRemoteAddr covers the fallback: a dialer an embedder builds
// without a dial history records no address, and a network or websocket result
// then carried an empty ip for a connection that had a good one.
func TestDialedIPOrRemoteAddr(t *testing.T) {
	conn := stubConn{remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 6379}}

	require.Equal(t, "198.51.100.7", DialedIPOrRemoteAddr(stubDialedIP{ip: "198.51.100.7"}, "example.com", conn, false), "the dialer's answer wins")
	require.Equal(t, "192.0.2.10", DialedIPOrRemoteAddr(stubDialedIP{}, "example.com", conn, false), "the connection's remote address is the fallback")
	require.Equal(t, "192.0.2.10", DialedIPOrRemoteAddr(nil, "example.com", conn, false))
	require.Equal(t, "", DialedIPOrRemoteAddr(stubDialedIP{}, "example.com", nil, false))
	require.Equal(t, "", DialedIPOrRemoteAddr(stubDialedIP{}, "example.com", stubConn{}, false), "a connection with no address yields nothing")

	// a proxied connection's remote address is the proxy's, so it is not used
	require.Equal(t, "", DialedIPOrRemoteAddr(stubDialedIP{}, "example.com", conn, true), "the proxy address is not the target's")
	require.Equal(t, "198.51.100.7", DialedIPOrRemoteAddr(stubDialedIP{ip: "198.51.100.7"}, "example.com", conn, true), "the dialer's own answer is still used")
}
