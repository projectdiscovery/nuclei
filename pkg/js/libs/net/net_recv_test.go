package net

import (
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// dataWithErrConn returns its payload and err from the same Read call, like
// crypto/tls does when a close_notify follows the last record.
type dataWithErrConn struct {
	net.Conn
	payload []byte
	err     error
	reads   int
}

func (c *dataWithErrConn) Read(b []byte) (int, error) {
	c.reads++
	if c.payload != nil {
		n := copy(b, c.payload)
		c.payload = nil
		return n, c.err
	}
	return 0, c.err
}

func (c *dataWithErrConn) SetDeadline(time.Time) error { return nil }
func (c *dataWithErrConn) Close() error                { return nil }

func TestRecvReturnsDataReadWithError(t *testing.T) {
	fc := &dataWithErrConn{payload: []byte("last-frame"), err: io.EOF}
	c := &NetConn{conn: fc, timeout: time.Second}

	got, err := c.recv(64)
	require.NoError(t, err)
	require.Equal(t, "last-frame", string(got))

	// The error is reported on the next call without reading again.
	got, err = c.recv(64)
	require.Error(t, err)
	require.ErrorIs(t, err, io.EOF)
	require.Empty(t, got)
	require.Equal(t, 1, fc.reads)

	// After that, Recv reads from the connection again.
	_, err = c.recv(64)
	require.Error(t, err)
	require.Equal(t, 2, fc.reads)
}

func TestRecvStringReturnsDataReadWithError(t *testing.T) {
	c := &NetConn{conn: &dataWithErrConn{payload: []byte("bye"), err: io.EOF}, timeout: time.Second}

	got, err := c.RecvString(64)
	require.NoError(t, err)
	require.Equal(t, "bye", got)

	_, err = c.RecvString(64)
	require.ErrorIs(t, err, io.EOF)
}

func TestRecvClearsPendingErrorOnClose(t *testing.T) {
	c := &NetConn{conn: &dataWithErrConn{payload: []byte("x"), err: io.EOF}, timeout: time.Second}
	_, err := c.recv(8)
	require.NoError(t, err)
	require.NoError(t, c.Close())
	require.Nil(t, c.pendingErr)
}

// TestRecvTLSDeliversBytesBeforeClose checks that the server's last bytes are
// returned before the close is reported over a real TLS connection.
func TestRecvTLSDeliversBytesBeforeClose(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	defer srv.Close()
	cert := srv.TLS.Certificates

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert})
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	want := []byte("goaway-then-close")
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		// One Write followed by Close: the data record and close_notify are
		// typically flushed back to back.
		_, _ = conn.Write(want)
		_ = conn.Close()
	}()

	raw, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	require.NoError(t, err)
	c := &NetConn{conn: raw, timeout: 5 * time.Second}
	defer func() { _ = c.Close() }()

	var got []byte
	for i := 0; i < 10; i++ {
		b, err := c.recv(4096)
		got = append(got, b...)
		if err != nil {
			break
		}
	}
	require.Equal(t, string(want), string(got))
}

func TestRecvFullReadAllAndResets(t *testing.T) {
	// -1 means "read everything", like 0
	c := &NetConn{conn: &dataWithErrConn{payload: []byte("all"), err: io.EOF}, timeout: time.Second}
	got, err := c.recvFull(-1)
	require.NoError(t, err)
	require.Equal(t, "all", string(got))

	// a reset is an error, not an empty successful read
	c = &NetConn{conn: &dataWithErrConn{err: syscall.ECONNRESET}, timeout: time.Second}
	_, err = c.recvFull(0)
	require.ErrorIs(t, err, syscall.ECONNRESET)

	// data that arrived before the reset is returned, then the reset
	c = &NetConn{conn: &dataWithErrConn{payload: []byte("partial"), err: syscall.ECONNRESET}, timeout: time.Second}
	got, err = c.recvFull(0)
	require.NoError(t, err)
	require.Equal(t, "partial", string(got))
	_, err = c.recv(8)
	require.ErrorIs(t, err, syscall.ECONNRESET)
}

// readLenConn records the buffer length each Read call is offered, so a test
// can see how much Recv was willing to allocate.
type readLenConn struct {
	net.Conn
	lens []int
}

func (c *readLenConn) Read(b []byte) (int, error) {
	c.lens = append(c.lens, len(b))
	return 0, io.EOF
}

func (c *readLenConn) SetDeadline(time.Time) error { return nil }
func (c *readLenConn) Close() error                { return nil }

func TestRecvClampsBufferAtTheRecvFullLimit(t *testing.T) {
	fc := &readLenConn{}
	c := &NetConn{conn: fc, timeout: time.Second}

	// A huge count is clamped to the 8MB RecvFull limit before the buffer is
	// allocated; without the clamp Read would be offered 1GB here.
	_, _ = c.recv(1 << 30)
	require.Equal(t, []int{maxRecvBuffer}, fc.lens)

	// A count under the limit is offered as is.
	_, _ = c.recv(64)
	require.Equal(t, []int{maxRecvBuffer, 64}, fc.lens)
}

func TestRecvRejectsNegativeAndClampsHugeCounts(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	conn := &NetConn{conn: client}

	require.NotPanics(t, func() {
		_, err := conn.recv(-1)
		require.Error(t, err)
	})

	go func() { _, _ = server.Write([]byte("hello")) }()
	require.NotPanics(t, func() {
		got, err := conn.recv(1 << 30)
		require.NoError(t, err)
		require.Equal(t, "hello", string(got))
	})
}
