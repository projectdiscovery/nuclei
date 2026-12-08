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
