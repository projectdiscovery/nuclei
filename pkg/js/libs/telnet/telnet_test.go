package telnet

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// loginServer prompts for a login and a password, rejects every attempt and
// reports the lines it received.
func loginServer(t *testing.T) (int, <-chan []string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	got := make(chan []string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		var lines []string
		_, _ = conn.Write([]byte("login: "))
		user, err := r.ReadString('\n')
		if err != nil {
			got <- lines
			return
		}
		lines = append(lines, user)
		_, _ = conn.Write([]byte("Password: "))
		pass, err := r.ReadString('\n')
		if err == nil {
			lines = append(lines, pass)
			_, _ = conn.Write([]byte("\r\nLogin incorrect\r\n"))
		}
		got <- lines
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

func TestConnectAuthenticatesWithPartialCredentials(t *testing.T) {
	execID := "telnet-partial-creds"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })
	ctx := context.WithValue(context.Background(), "executionId", execID) //nolint:staticcheck

	for _, tc := range []struct{ user, pass string }{{"admin", ""}, {"", "secret"}} {
		port, got := loginServer(t)
		ok, err := (&TelnetClient{}).Connect(ctx, "127.0.0.1", port, tc.user, tc.pass)
		require.Error(t, err, "a rejected login must not report success (%q/%q)", tc.user, tc.pass)
		require.False(t, ok)
		lines := <-got
		require.Equal(t, []string{tc.user + "\r\n", tc.pass + "\r\n"}, lines)
	}
}
