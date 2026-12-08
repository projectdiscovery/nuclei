package rsync_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/libs/rsync"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func startMockRsyncServer(t *testing.T, network, addr string, handle func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("listen %s %s unavailable: %v", network, addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handle(c)
			}(conn)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

func readClientGreeting(c net.Conn) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(c, 64)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return line, nil
}

func initTestExec(t *testing.T, execID string) context.Context {
	t.Helper()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })
	return context.WithValue(t.Context(), "executionId", execID) //nolint:staticcheck
}

func TestIsRsyncSendsValidGreeting(t *testing.T) {
	ctx := initTestExec(t, "exec-rsync-greeting")
	gotCh := make(chan string, 1)
	host, port := startMockRsyncServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
		if req, err := readClientGreeting(c); err == nil {
			gotCh <- req
		}
		_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
	})

	resp, err := rsync.IsRsync(ctx, host, port)
	require.NoError(t, err)
	require.True(t, resp.IsRsync)
	require.Equal(t, "31.0", resp.Banner)
	select {
	case got := <-gotCh:
		require.Equal(t, "@RSYNCD: 29\n", got)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for client greeting")
	}
}

func TestIsRsyncResponses(t *testing.T) {
	oversized := "@RSYNCD: 31.0 " + strings.Repeat("a", 8192)
	tests := []struct {
		name        string
		reply       string
		bannerFirst bool
		wantIsRsync bool
		wantBanner  string
		wantPrefix  string
	}{
		{name: "standard LF banner", reply: "@RSYNCD: 31.0\n", wantIsRsync: true, wantBanner: "31.0"},
		{name: "banner-first daemon", reply: "@RSYNCD: 31.0\n", bannerFirst: true, wantIsRsync: true, wantBanner: "31.0"},
		{name: "CRLF banner trims CR", reply: "@RSYNCD: 31.0\r\n", wantIsRsync: true, wantBanner: "31.0"},
		{name: "digests and extra lines", reply: "@RSYNCD: 31.0 sha512 sha256\n@RSYNCD: OK\n", wantIsRsync: true, wantBanner: "31.0 sha512 sha256"},
		{name: "no space after header", reply: "@RSYNCD:31.0\n", wantIsRsync: true, wantBanner: "31.0"},
		{name: "exact 8-byte header", reply: "@RSYNCD:", wantIsRsync: true, wantBanner: ""},
		{name: "9-byte header with LF", reply: "@RSYNCD:\n", wantIsRsync: true, wantBanner: ""},
		{name: "1-byte non-rsync reply", reply: "\x00", wantIsRsync: false},
		{name: "4-byte non-rsync reply", reply: "OK\r\n", wantIsRsync: false},
		{name: "SSH banner", reply: "SSH-2.0-OpenSSH_9.0\r\n", wantIsRsync: false},
		{name: "empty EOF response", reply: "", wantIsRsync: false},
		{name: "oversized banner bounded", reply: oversized, wantIsRsync: true, wantPrefix: "31.0 aaaa"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := initTestExec(t, "exec-rsync-"+t.Name())
			host, port := startMockRsyncServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
				if tc.bannerFirst {
					_, _ = c.Write([]byte(tc.reply))
					_, _ = readClientGreeting(c)
					return
				}
				_, _ = readClientGreeting(c)
				if tc.reply != "" {
					_, _ = c.Write([]byte(tc.reply))
				}
			})

			resp, err := rsync.IsRsync(ctx, host, port)
			require.NoError(t, err)
			require.Equal(t, tc.wantIsRsync, resp.IsRsync)
			if tc.wantPrefix != "" {
				require.True(t, strings.HasPrefix(resp.Banner, tc.wantPrefix))
				require.LessOrEqual(t, len(resp.Banner), 4096)
			} else {
				require.Equal(t, tc.wantBanner, resp.Banner)
			}
		})
	}
}

func TestIsRsyncCancellationEarlyExitAndIPv6(t *testing.T) {
	t.Run("context deadline interrupts stalled server", func(t *testing.T) {
		baseCtx := initTestExec(t, "exec-rsync-cancel")
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		host, port := startMockRsyncServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
			_, _ = readClientGreeting(c)
			<-release
		})

		ctx, cancel := context.WithTimeout(baseCtx, 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := rsync.IsRsync(ctx, host, port)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Less(t, time.Since(start), 2*time.Second)
	})

	t.Run("non-rsync single byte exits without waiting for timeout", func(t *testing.T) {
		ctx := initTestExec(t, "exec-rsync-early-exit")
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		host, port := startMockRsyncServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
			_, _ = readClientGreeting(c)
			_, _ = c.Write([]byte{0x00})
			<-release
		})

		start := time.Now()
		resp, err := rsync.IsRsync(ctx, host, port)
		require.NoError(t, err)
		require.False(t, resp.IsRsync)
		require.Less(t, time.Since(start), 2*time.Second)
	})

	t.Run("bracketed IPv6 host connects cleanly", func(t *testing.T) {
		_, port := startMockRsyncServer(t, "tcp6", "[::1]:0", func(c net.Conn) {
			_, _ = readClientGreeting(c)
			_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
		})
		ctx := initTestExec(t, "exec-rsync-ipv6")
		resp, err := rsync.IsRsync(ctx, "[::1]", port)
		require.NoError(t, err)
		require.True(t, resp.IsRsync)
		require.Equal(t, "31.0", resp.Banner)
	})
}

// resetConn aborts c with a TCP RST instead of a FIN.
func resetConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

func TestIsRsyncConnectionResetIsNegative(t *testing.T) {
	// A peer that resets an established connection is not an rsync server;
	// it must not surface as an error that fails the template request for
	// that host. Each handler resets only after the client's greeting has
	// arrived, so the reset hits the probe and not the dial.
	tests := []struct {
		name   string
		handle func(net.Conn)
	}{
		{name: "reset with greeting unread", handle: func(c net.Conn) {
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
			resetConn(c)
		}},
		{name: "reset without reply", handle: func(c net.Conn) {
			_, _ = readClientGreeting(c)
			resetConn(c)
		}},
		{name: "reset after 3-byte non-rsync reply", handle: func(c net.Conn) {
			_, _ = readClientGreeting(c)
			_, _ = c.Write([]byte("abc"))
			resetConn(c)
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := initTestExec(t, "exec-rsync-"+t.Name())
			host, port := startMockRsyncServer(t, "tcp", "127.0.0.1:0", tc.handle)

			resp, err := rsync.IsRsync(ctx, host, port)
			require.NoError(t, err)
			require.False(t, resp.IsRsync)
			require.Empty(t, resp.Banner)
		})
	}
}

func TestIsRsyncJSExecution(t *testing.T) {
	// Matches production template javascript/enumeration/rsync/rsync-version.yaml.
	script := `
		let m = require('nuclei/rsync');
		let response = m.IsRsync(Host, Port);
		Export(response);
	`
	execID := "exec-rsync-js"
	_ = initTestExec(t, execID)

	host, port := startMockRsyncServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
		if req, err := readClientGreeting(c); err != nil || req != "@RSYNCD: 29\n" {
			return
		}
		_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
	})

	program, err := compiler.SourceAutoMode(script, false)
	require.NoError(t, err)
	args := compiler.NewExecuteArgs()
	args.Args["Host"] = host
	args.Args["Port"] = port

	res, err := compiler.New().ExecuteWithOptions(t.Context(), program, args, &compiler.ExecuteOptions{
		ExecutionId:     execID,
		Source:          &script,
		TimeoutVariants: &types.Timeouts{JsCompilerExecutionTimeout: 5 * time.Second},
	})
	require.NoError(t, err)
	require.True(t, res.GetSuccess())

	var parsed struct {
		IsRsync bool   `json:"IsRsync"`
		Banner  string `json:"Banner"`
	}
	raw, ok := res["response"].(string)
	require.True(t, ok)
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	require.True(t, parsed.IsRsync)
	require.Equal(t, "31.0", parsed.Banner)
}
