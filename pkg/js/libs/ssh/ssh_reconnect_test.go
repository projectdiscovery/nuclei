package ssh_test

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	libssh "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/ssh"
)

// closeCountingListener counts the accepted connections the server closes.
type closeCountingListener struct {
	net.Listener
	closed *atomic.Int32
}

func (l closeCountingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	return closeCountingConn{Conn: conn, closed: l.closed}, nil
}

type closeCountingConn struct {
	net.Conn
	closed *atomic.Int32
}

func (c closeCountingConn) Close() error {
	c.closed.Add(1)

	return c.Conn.Close()
}

func TestReconnectClosesPreviousConnection(t *testing.T) {
	t.Parallel()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	closed := new(atomic.Int32)
	host, port := serveSSH(t, closeCountingListener{Listener: listener, closed: closed})

	client := new(libssh.SSHClient)
	connect(t, client, host, port)
	connect(t, client, host, port)

	// the first connection must be closed by the second Connect, while the
	// second is still open
	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("the first connection was not closed when the client reconnected")
		}
		time.Sleep(10 * time.Millisecond)
	}

	closeClient(t, client)
}
