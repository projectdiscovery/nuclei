package network

import (
	"context"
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

	got, err := readExactly(context.Background(), client, 11, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, "220-ready\r\n", string(got),
		"a step that asks for 11 bytes has to get all 11, not the first segment")
}

// A reply shorter than the step asked for is an upper bound reached, not a peer
// that is still writing: the step must not sit on the read deadline for it.
func TestReadExactlyReturnsAShortReplyWithoutWaitingForTheTimeout(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	go func() {
		_, _ = server.Write([]byte("220 ready\r\n"))
		// The peer keeps the connection open and sends nothing more.
		time.Sleep(3 * time.Second)
	}()

	started := time.Now()
	got, err := readExactly(context.Background(), client, 1024, 5*time.Second)
	elapsed := time.Since(started)

	require.NoError(t, err)
	require.Equal(t, "220 ready\r\n", string(got))
	require.Less(t, elapsed, 2*time.Second,
		"a 10-byte reply to a 1024-byte read must not wait out the 5s timeout")
}

// The size comes from the template, so it is bounded by the same limit Compile
// enforces: a read Compile accepts must not be rejected here at run time.
func TestReadExactlyRejectsAReadAboveTheCompileLimit(t *testing.T) {
	require.LessOrEqual(t, int64(reader.MaxReadSize), int64(maxReadSize),
		"a read Compile accepts must not be rejected by readExactly")

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	_, err := readExactly(context.Background(), client, maxReadSize+1, time.Second)
	require.ErrorContains(t, err, "invalid read")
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

	got, err := readExactly(context.Background(), conn, 1024, time.Second)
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

// A peer that drips its reply one byte at a time must not hold the step past
// its timeout: the idle window shortens each later wait, it does not restart
// the deadline the step set.
func TestReadExactlyDoesNotExtendTheStepDeadline(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	go func() {
		// One byte every 100ms: inside the 250ms idle window each time, so a
		// deadline that moves with every read would run for 64 * 100ms.
		for i := 0; i < 64; i++ {
			if _, err := server.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	started := time.Now()
	got, err := readExactly(context.Background(), client, 64, 300*time.Millisecond)
	elapsed := time.Since(started)

	require.NoError(t, err, "the prompt read so far is kept")
	require.Less(t, elapsed, time.Second, "the step deadline bounds the whole read")
	require.Less(t, len(got), 64, "the dripped reply is cut at the step deadline")
}
