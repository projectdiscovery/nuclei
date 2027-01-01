package rsync

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type stubConn struct {
	net.Conn
	readData    []byte
	readErr     error
	writeErr    error
	deadlineErr error
	writes      int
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
func (c *stubConn) SetDeadline(_ time.Time) error { return c.deadlineErr }
func (c *stubConn) Close() error                  { return nil }

// cancelOnWriteConn cancels the probe context and fails the write, as if the
// caller's deadline expired mid-write.
type cancelOnWriteConn struct {
	stubConn
	cancel context.CancelFunc
}

func (c *cancelOnWriteConn) Write(_ []byte) (int, error) {
	c.cancel()
	return 0, syscall.EPIPE
}

type stubRead struct {
	data string
	err  error
}

// seqReadConn returns one scripted result per Read call. onLastRead, if set,
// runs before the final scripted read is returned.
type seqReadConn struct {
	stubConn
	reads      []stubRead
	onLastRead func()
}

func (c *seqReadConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, io.EOF
	}
	r := c.reads[0]
	c.reads = c.reads[1:]
	if len(c.reads) == 0 && c.onLastRead != nil {
		c.onLastRead()
	}
	return copy(p, r.data), r.err
}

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

	t.Run("set deadline failure returns negative without error and skips write", func(t *testing.T) {
		conn := &stubConn{deadlineErr: errors.New("simulated deadline failure")}
		resp, err := probeRsync(t.Context(), conn, time.Second)
		require.NoError(t, err)
		require.False(t, resp.IsRsync)
		require.Zero(t, conn.writes)
	})

	t.Run("write failure returns negative without error", func(t *testing.T) {
		for _, writeErr := range []error{syscall.EPIPE, syscall.ECONNRESET, os.ErrDeadlineExceeded} {
			resp, err := probeRsync(t.Context(), &stubConn{writeErr: writeErr}, time.Second)
			require.NoError(t, err, "write error %v", writeErr)
			require.False(t, resp.IsRsync, "write error %v", writeErr)
		}
	})

	t.Run("write failure after cancel returns context error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		conn := &cancelOnWriteConn{cancel: cancel}
		resp, err := probeRsync(ctx, conn, time.Second)
		require.ErrorIs(t, err, context.Canceled)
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

	t.Run("read errors return negative without error", func(t *testing.T) {
		for _, readErr := range []error{syscall.ECONNRESET, os.ErrDeadlineExceeded, errors.New("simulated read failure")} {
			for _, data := range []string{"", "OK", "@RSY", "@RSYNCD: 31.0"} {
				resp, err := probeRsync(t.Context(), &stubConn{readData: []byte(data), readErr: readErr}, time.Second)
				require.NoError(t, err, "data %q, read error %v", data, readErr)
				require.False(t, resp.IsRsync, "data %q, read error %v", data, readErr)
			}
		}
	})

	t.Run("complete greeting wins over read error in the same read", func(t *testing.T) {
		resp, err := probeRsync(t.Context(), &stubConn{readData: []byte("@RSYNCD: 31.0\n"), readErr: syscall.ECONNRESET}, time.Second)
		require.NoError(t, err)
		require.True(t, resp.IsRsync)
		require.Equal(t, "31.0", resp.Banner)
	})

	t.Run("unterminated magic then reset on the next read is negative", func(t *testing.T) {
		for _, prefix := range []string{"@RSY", "@RSYNCD: 31.0"} {
			conn := &seqReadConn{reads: []stubRead{{data: prefix}, {err: syscall.ECONNRESET}}}
			resp, err := probeRsync(t.Context(), conn, time.Second)
			require.NoError(t, err, "prefix %q", prefix)
			require.False(t, resp.IsRsync, "prefix %q", prefix)
		}
	})

	t.Run("read failure after cancel returns context error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		conn := &seqReadConn{reads: []stubRead{{data: "@RSY"}, {err: syscall.ECONNRESET}}, onLastRead: cancel}
		resp, err := probeRsync(ctx, conn, time.Second)
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, resp.IsRsync)
	})

	t.Run("zero-byte nil-error read returns negative without error", func(t *testing.T) {
		resp, err := probeRsync(t.Context(), &stubConn{}, time.Second)
		require.NoError(t, err)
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
