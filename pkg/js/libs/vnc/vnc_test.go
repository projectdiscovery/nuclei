package vnc

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	vnclib "github.com/alexsnet/go-vnc"
	"github.com/stretchr/testify/require"
)

// serveRFB plays the server side of the RFB 3.8 handshake up to the security
// result, using the given security-type list and result.
func serveRFB(t *testing.T, conn net.Conn, secTypes []byte, result uint32, reason string) {
	t.Helper()
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("RFB 003.008\n"))
	buf := make([]byte, 12)
	if _, err := conn.Read(buf); err != nil {
		return
	}
	if len(secTypes) == 0 {
		msg := make([]byte, 5, 5+len(reason))
		binary.BigEndian.PutUint32(msg[1:], uint32(len(reason)))
		msg = append(msg, reason...)
		_, _ = conn.Write(msg)
		return
	}
	_, _ = conn.Write(append([]byte{byte(len(secTypes))}, secTypes...))
	sel := make([]byte, 1)
	if _, err := conn.Read(sel); err != nil {
		return
	}
	// VNC authentication: 16 byte challenge, 16 byte response
	_, _ = conn.Write(make([]byte, 16))
	resp := make([]byte, 16)
	if _, err := conn.Read(resp); err != nil {
		return
	}
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, result)
	_, _ = conn.Write(out)
	if result != 0 {
		msg := make([]byte, 4, 4+len(reason))
		binary.BigEndian.PutUint32(msg, uint32(len(reason)))
		msg = append(msg, reason...)
		_, _ = conn.Write(msg)
	}
}

func handshakeError(t *testing.T, secTypes []byte, result uint32, reason string) error {
	t.Helper()
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go serveRFB(t, server, secTypes, result, reason)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	c, err := vnclib.Connect(context.Background(), client, vnclib.NewClientConfig("secret"))
	if c != nil {
		_ = c.Close()
	}
	return err
}

func TestIsAuthErrorOnlyForRejectedPassword(t *testing.T) {
	// the server rejects the password
	err := handshakeError(t, []byte{2}, 1, "Authentication failed")
	require.Error(t, err)
	require.True(t, isAuthError(err), "rejected password is an authentication failure: %v", err)

	// the server offers no security type the client can use
	err = handshakeError(t, []byte{19}, 0, "")
	require.Error(t, err)
	require.False(t, isAuthError(err), "no suitable auth scheme is not a rejected password: %v", err)

	// the server refuses the connection before authentication
	err = handshakeError(t, nil, 0, "too many connections")
	require.Error(t, err)
	require.False(t, isAuthError(err), "a refused connection is not a rejected password: %v", err)

	require.False(t, isAuthError(nil))
}
