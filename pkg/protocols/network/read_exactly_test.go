package network

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/utils/reader"
	"github.com/stretchr/testify/require"
)

// A step that asks for n bytes of a prompt means n bytes. A server that writes
// the prompt in two segments must not leave the step with the first half: the
// next step matches against what this one read.
func TestReadExactlyWaitsForTheWholePrompt(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	go func() {
		_, _ = server.Write([]byte("220-"))
		time.Sleep(50 * time.Millisecond)
		_, _ = server.Write([]byte("ready\r\n"))
	}()

	got, err := readExactly(client, 11, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, "220-ready\r\n", string(got),
		"a step that asks for 11 bytes has to get all 11, not the first segment")
}

// The size comes from the template, so it is bounded: a step that asks for more
// than the reader package allows gets its error instead of a buffer that size.
func TestReadExactlyRejectsAReadAboveTheReaderLimit(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	_, err := readExactly(client, reader.MaxReadSize+1, time.Second)
	require.ErrorIs(t, err, reader.ErrTooLarge)
}

// A prompt that arrives and is then followed by a connection failure still
// reaches matching. One read used to return whatever the peer had sent and the
// failure after it was never seen; waiting for the whole prompt must not turn
// that failure into a lost prompt.
func TestReadExactlyKeepsAPromptFollowedByAConnectionFailure(t *testing.T) {
	conn := &failingAfterOneSegmentConn{
		segment: []byte("220 ready\r\n"),
		err:     errors.New("connection reset by peer"),
	}

	got, err := readExactly(conn, 1024, time.Second)
	require.NoError(t, err)
	require.Equal(t, "220 ready\r\n", string(got))
}

// failingAfterOneSegmentConn hands out one segment and then fails every read.
type failingAfterOneSegmentConn struct {
	net.Conn
	segment []byte
	err     error
}

func (c *failingAfterOneSegmentConn) Read(p []byte) (int, error) {
	if c.segment == nil {
		return 0, c.err
	}

	n := copy(p, c.segment)
	c.segment = nil

	return n, nil
}

func (c *failingAfterOneSegmentConn) SetDeadline(time.Time) error      { return nil }
func (c *failingAfterOneSegmentConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingAfterOneSegmentConn) SetWriteDeadline(time.Time) error { return nil }
