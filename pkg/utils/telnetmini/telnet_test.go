package telnetmini

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStripTelnetCommands(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{"plain text", []byte("Login: "), "Login: "},
		{"option negotiation", []byte{IAC, DO, 0x18, IAC, WILL, 0x01, 'h', 'i'}, "hi"},
		{"subnegotiation", []byte{IAC, SB, 0x18, 0x01, IAC, SE, 'o', 'k'}, "ok"},
		{"escaped IAC", []byte{'a', IAC, IAC, 'b'}, "a\xffb"},
		{"two-byte command", []byte{IAC, 241, 'x'}, "x"},
		{"non-ASCII text", []byte("\xe6\x9d\xb1\xe4\xba\xac"), "東京"},
		{"truncated command", []byte{'a', IAC}, "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, string(stripTelnetCommands(tt.in)))
		})
	}
}

func TestDetectEncryptionBannerExcludesNegotiation(t *testing.T) {
	client, server := net.Pipe()
	defer func() {
		_ = client.Close()
	}()

	go func() {
		defer func() {
			_ = server.Close()
		}()
		// Consume the IAC DO/WILL ENCRYPT probe.
		probe := make([]byte, 6)
		if _, err := io.ReadFull(server, probe); err != nil {
			return
		}
		_ = server.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = server.Write([]byte{IAC, DO, 0x18, IAC, WILL, 0x01, IAC, SB, 0x18, 0x01, IAC, SE})
		_, _ = server.Write([]byte("Ubuntu 26.04 \xe6\x9d\xb1\xe4\xba\xac\r\nlogin: "))
	}()

	info, err := DetectEncryption(client, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, "Ubuntu 26.04 東京\r\nlogin: ", info.Banner)
	require.Contains(t, info.Options, 0x18)
}

func serveOnce(t *testing.T, write func(conn net.Conn)) net.Conn {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		write(conn)
	}()
	conn, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// A fast flood hits the banner cap long before the deadline.
func TestDetectEncryptionStopsAtTheBannerCap(t *testing.T) {
	conn := serveOnce(t, func(conn net.Conn) {
		chunk := make([]byte, 1024)
		for i := range chunk {
			chunk[i] = 'A'
		}
		for {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	})
	start := time.Now()
	info, err := DetectEncryption(conn, 10*time.Second)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 5*time.Second, "the cap, not the 10s deadline, must end the read")
	require.GreaterOrEqual(t, len(info.Banner), maxEncryptionBanner)
	require.LessOrEqual(t, len(info.Banner), maxEncryptionBanner+1024)
}

// A slow trickle never reaches the cap, so only the overall deadline ends it.
func TestDetectEncryptionStopsAtTheOverallDeadline(t *testing.T) {
	conn := serveOnce(t, func(conn net.Conn) {
		for {
			if _, err := conn.Write([]byte("A")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	start := time.Now()
	info, err := DetectEncryption(conn, 600*time.Millisecond)
	require.NoError(t, err)
	elapsed := time.Since(start)
	require.GreaterOrEqual(t, elapsed, 500*time.Millisecond)
	require.Less(t, elapsed, 2*time.Second)
	require.Less(t, len(info.Banner), maxEncryptionBanner)
	require.NotEmpty(t, info.Banner)
}
