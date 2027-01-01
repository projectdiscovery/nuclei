package http

import (
	"context"
	"net"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

func TestHostWithoutPort(t *testing.T) {
	cases := map[string]string{
		"example.com":        "example.com",
		"example.com:8080":   "example.com",
		"192.0.2.1:443":      "192.0.2.1",
		"[2001:db8::1]":      "2001:db8::1",
		"[2001:db8::1]:8443": "2001:db8::1",
		"2001:db8::1":        "2001:db8::1",
		"[::1]":              "::1",
	}
	for in, want := range cases {
		if got := hostWithoutPort(in); got != want {
			t.Errorf("hostWithoutPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// The dialer records the dialed IP under the host it was given without
// brackets or port, so the key hostWithoutPort builds must find it.
func TestOutputIPFindsTheDialedIPForIPv6Targets(t *testing.T) {
	listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	opts := fastdialer.DefaultOptions
	opts.WithDialerHistory = true
	dialer, err := fastdialer.NewDialer(opts)
	require.NoError(t, err)
	defer dialer.Close()

	target := listener.Addr().String() // [::1]:port
	conn, err := dialer.Dial(context.Background(), "tcp", target)
	require.NoError(t, err)
	_ = conn.Close()

	for _, host := range []string{target, "[::1]"} {
		key := hostWithoutPort(host)
		require.Equal(t, "::1", key)
		require.Equal(t, "::1", outputIP("", host, key, dialer.GetDialedIP), host)
	}
}
