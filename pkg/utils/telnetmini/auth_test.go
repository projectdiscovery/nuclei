package telnetmini

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeTelnetServer plays a login dialogue. script is a list of server
// writes; after each write except the last it waits for one CRLF line from
// the client and records it.
func fakeTelnetServer(t *testing.T, script [][]byte) (net.Conn, <-chan []string) {
	t.Helper()
	client, server := net.Pipe()
	got := make(chan []string, 1)
	go func() {
		defer func() { _ = server.Close() }()
		var lines []string
		rd := bufio.NewReader(server)
		for i, out := range script {
			_ = server.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := server.Write(out); err != nil {
				break
			}
			if i == len(script)-1 {
				break
			}
			_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
			line, err := rd.ReadString('\n')
			if err != nil {
				break
			}
			lines = append(lines, strings.TrimRight(string(stripTelnetCommands([]byte(line))), "\r\n"))
		}
		got <- lines
	}()
	return client, got
}

// A banner longer than a handful of bytes before the login prompt used to
// make readUntil give up without a match, so Auth typed the username too
// early and the login never lined up.
func TestAuthWithLongBanner(t *testing.T) {
	banner := strings.Repeat("Welcome to the lab router, authorised use only. ", 4) + "\r\nrouter login: "
	conn, got := fakeTelnetServer(t, [][]byte{
		append([]byte{IAC, DO, 24, IAC, WILL, 1}, banner...),
		[]byte("Password: "),
		[]byte("Last login: never\r\nrouter$ "),
	})
	c := New(conn)
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	require.NoError(t, c.Auth(ctx, "admin", "hunter2"))
	require.Equal(t, []string{"admin", "hunter2"}, <-got)
}

func TestAuthReportsFailureAfterLongBanner(t *testing.T) {
	banner := strings.Repeat("x", 300) + "\r\nlogin: "
	conn, _ := fakeTelnetServer(t, [][]byte{
		[]byte(banner),
		[]byte("Password: "),
		[]byte("\r\nLogin incorrect\r\nlogin: "),
	})
	c := New(conn)
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := c.Auth(ctx, "admin", "wrong")
	require.EqualError(t, err, "authentication failed")
}

// A server that streams negotiation forever without ever prompting must not
// keep the client reading until the context expires.
func TestReadUntilStopsOnNegotiationFlood(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		defer func() { _ = server.Close() }()
		chunk := []byte{}
		for i := 0; i < 4096; i++ {
			chunk = append(chunk, IAC, WONT, 1)
		}
		for {
			_ = server.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := server.Write(chunk); err != nil {
				return
			}
		}
	}()
	c := New(client)
	c.ReadCapBytes = 1024
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, _, err := c.readUntil(ctx, "login:")
	require.Error(t, err)
	require.Less(t, time.Since(start), 2*time.Second)
}

// A long motd with no recognised prompt after a good login is not a failure.
func TestAuthLongMotdWithoutPromptIsNotFailure(t *testing.T) {
	conn, _ := fakeTelnetServer(t, [][]byte{
		[]byte("login: "),
		[]byte("Password: "),
		[]byte(strings.Repeat("motd line without a prompt\r\n", 3000)),
	})
	c := New(conn)
	c.ReadCapBytes = 4096
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, c.Auth(ctx, "admin", "pw"))
}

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
