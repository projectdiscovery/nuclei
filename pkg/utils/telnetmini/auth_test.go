package telnetmini

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// serve runs script against the server side of a pipe and returns the client.
func serve(t *testing.T, script func(w net.Conn, r *bufio.Reader)) *Client {
	t.Helper()
	cli, srv := net.Pipe()
	t.Cleanup(func() { _ = cli.Close(); _ = srv.Close() })
	go func() {
		_ = srv.SetDeadline(time.Now().Add(5 * time.Second))
		script(srv, bufio.NewReader(srv))
	}()
	return New(cli)
}

func authCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestAuthPasswordOnlyServer(t *testing.T) {
	var got string
	c := serve(t, func(w net.Conn, r *bufio.Reader) {
		_, _ = w.Write([]byte("Password: "))
		got, _ = r.ReadString('\n')
		_, _ = w.Write([]byte("\r\nrouter> "))
	})
	require.NoError(t, c.Auth(authCtx(t), "", "secret"))
	require.Equal(t, "secret\r\n", got)
}

func TestAuthPasswordOnlyServerRejects(t *testing.T) {
	c := serve(t, func(w net.Conn, r *bufio.Reader) {
		_, _ = w.Write([]byte("Password: "))
		_, _ = r.ReadString('\n')
		_, _ = w.Write([]byte("\r\nLogin incorrect\r\n"))
	})
	require.ErrorContains(t, c.Auth(authCtx(t), "", "bad"), "authentication failed")
}

func TestAuthUsernameWithoutPassword(t *testing.T) {
	var got string
	c := serve(t, func(w net.Conn, r *bufio.Reader) {
		_, _ = w.Write([]byte("login: "))
		got, _ = r.ReadString('\n')
		_, _ = w.Write([]byte("\r\nguest@host$ ")) // account without a password
	})
	require.NoError(t, c.Auth(authCtx(t), "guest", ""))
	require.Equal(t, "guest\r\n", got)
}

func TestAuthUsernameWithoutPasswordAsksForOne(t *testing.T) {
	var user, pass string
	c := serve(t, func(w net.Conn, r *bufio.Reader) {
		_, _ = w.Write([]byte("login: "))
		user, _ = r.ReadString('\n')
		_, _ = w.Write([]byte("Password: "))
		pass, _ = r.ReadString('\n')
		_, _ = w.Write([]byte("\r\nLogin incorrect\r\n"))
	})
	require.ErrorContains(t, c.Auth(authCtx(t), "admin", ""), "authentication failed")
	require.Equal(t, "admin\r\n", user)
	require.Equal(t, "\r\n", pass)
}

func TestAuthFindsLoginPromptAfterALongBanner(t *testing.T) {
	var user, pass string
	c := serve(t, func(w net.Conn, r *bufio.Reader) {
		_, _ = w.Write([]byte("Welcome to the Acme Corporation maintenance console.\r\nAuthorized use only.\r\n\r\nlogin: "))
		user, _ = r.ReadString('\n')
		_, _ = w.Write([]byte("Password: "))
		pass, _ = r.ReadString('\n')
		_, _ = w.Write([]byte("\r\nLogin incorrect\r\n"))
	})
	require.ErrorContains(t, c.Auth(authCtx(t), "root", "toor"), "authentication failed")
	require.Equal(t, "root\r\n", user)
	require.Equal(t, "toor\r\n", pass)
}
