package rsync

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type stubConn struct {
	net.Conn
	readData []byte
	readErr  error
	writeErr error
	writes   int
}

func (c *stubConn) Read(p []byte) (int, error) {
	n := copy(p, c.readData)
	c.readData = c.readData[n:]
	return n, c.readErr
}
func (c *stubConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}
func (c *stubConn) SetDeadline(_ time.Time) error { return nil }
func (c *stubConn) Close() error                  { return nil }

func TestProbeRsyncEdgeCases(t *testing.T) {
	t.Run("already canceled context skips network IO", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		conn := &stubConn{}
		resp, err := probeRsync(ctx, conn, time.Second)
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, resp.IsRsync)
		require.Zero(t, conn.writes)
	})

	t.Run("write failure propagates original error", func(t *testing.T) {
		sentinel := errors.New("simulated write failure")
		resp, err := probeRsync(t.Context(), &stubConn{writeErr: sentinel}, time.Second)
		require.ErrorIs(t, err, sentinel)
		require.False(t, resp.IsRsync)
	})

	t.Run("silent server timeout returns negative without error", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		go func() { _, _ = bufio.NewReader(server).ReadString('\n') }()

		resp, err := probeRsync(t.Context(), client, 80*time.Millisecond)
		require.NoError(t, err)
		require.False(t, resp.IsRsync)
	})

	t.Run("stalled partial magic banner timeout returns negative without error", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		go func() {
			_, _ = bufio.NewReader(server).ReadString('\n')
			_, _ = server.Write([]byte("@RSYNCD:"))
		}()

		resp, err := probeRsync(t.Context(), client, 80*time.Millisecond)
		require.NoError(t, err)
		require.False(t, resp.IsRsync)
	})

	t.Run("non-rsync bytes with read error propagates sentinel", func(t *testing.T) {
		sentinel := errors.New("simulated read failure")
		resp, err := probeRsync(t.Context(), &stubConn{readData: []byte("OK"), readErr: sentinel}, time.Second)
		require.ErrorIs(t, err, sentinel)
		require.False(t, resp.IsRsync)
	})

	t.Run("zero-byte nil-error read returns ErrNoProgress", func(t *testing.T) {
		resp, err := probeRsync(t.Context(), &stubConn{}, time.Second)
		require.ErrorIs(t, err, io.ErrNoProgress)
		require.False(t, resp.IsRsync)
	})

	t.Run("truncated magic prefixes 1 to 7 bytes do not panic", func(t *testing.T) {
		for n := 1; n < len(rsyncMagicHeader); n++ {
			prefix := rsyncMagicHeader[:n]
			client, server := net.Pipe()
			go func() {
				defer func() { _ = server.Close() }()
				_, _ = bufio.NewReader(server).ReadString('\n')
				_, _ = server.Write([]byte(prefix))
			}()

			resp, err := probeRsync(t.Context(), client, time.Second)
			_ = client.Close()
			require.NoError(t, err)
			require.False(t, resp.IsRsync, "prefix %q must not match", prefix)
		}
	})

	t.Run("two-chunk split at every boundary reassembles greeting", func(t *testing.T) {
		greeting := "@RSYNCD: 31.0\n"
		for split := 1; split < len(greeting); split++ {
			client, server := net.Pipe()
			go func(s int) {
				defer func() { _ = server.Close() }()
				_, _ = bufio.NewReader(server).ReadString('\n')
				_, _ = server.Write([]byte(greeting[:s]))
				_, _ = server.Write([]byte(greeting[s:]))
			}(split)

			resp, err := probeRsync(t.Context(), client, time.Second)
			_ = client.Close()
			require.NoError(t, err)
			require.True(t, resp.IsRsync)
			require.Equal(t, "31.0", resp.Banner)
		}
	})

	t.Run("EOF right after greeting without newline succeeds", func(t *testing.T) {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			_, _ = io.ReadFull(server, make([]byte, len(rsyncClientGreeting)))
			_, _ = server.Write([]byte("@RSYNCD: 31.0"))
		}()

		resp, err := probeRsync(t.Context(), client, time.Second)
		_ = client.Close()
		require.NoError(t, err)
		require.True(t, resp.IsRsync)
		require.Equal(t, "31.0", resp.Banner)
	})
}
