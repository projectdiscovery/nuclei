package smb

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func startSMBGhostTestServer(t *testing.T, handler func(net.Conn)) (string, int) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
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
				// Drain the negotiate probe before replying.
				buf := make([]byte, len(pkt))
				_, _ = io.ReadFull(c, buf)
				handler(c)
			}(conn)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

func initSMBGhostTestExec(t *testing.T, execID string) {
	t.Helper()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })
}

func makeSMBGhostPayload(vulnerable bool) []byte {
	payload := make([]byte, 72)
	copy(payload[:4], "\xfeSMB")
	if vulnerable {
		copy(payload[68:70], "\x11\x03")
		copy(payload[70:72], "\x02\x00")
	} else {
		copy(payload[68:70], "\x02\x02")
		copy(payload[70:72], "\x00\x00")
	}
	return payload
}

func TestDetectSMBGhostValidResponses(t *testing.T) {
	execID := "exec-smbghost-valid"
	initSMBGhostTestExec(t, execID)

	t.Run("vulnerable", func(t *testing.T) {
		payload := makeSMBGhostPayload(true)
		host, port := startSMBGhostTestServer(t, func(c net.Conn) {
			hdr := []byte{0x00, 0x00, 0x00, byte(len(payload))}
			_, _ = c.Write(append(hdr, payload...))
		})

		vuln, err := detectSMBGhost(context.Background(), execID, host, port)
		require.NoError(t, err)
		require.True(t, vuln)
	})

	t.Run("not vulnerable", func(t *testing.T) {
		payload := makeSMBGhostPayload(false)
		host, port := startSMBGhostTestServer(t, func(c net.Conn) {
			hdr := []byte{0x00, 0x00, 0x00, byte(len(payload))}
			_, _ = c.Write(append(hdr, payload...))
		})

		vuln, err := detectSMBGhost(context.Background(), execID, host, port)
		require.NoError(t, err)
		require.False(t, vuln)
	})
}

func TestDetectSMBGhostRejectsInvalidNetBIOSHeader(t *testing.T) {
	execID := "exec-smbghost-invalid-hdr"
	initSMBGhostTestExec(t, execID)

	t.Run("negative int32 0xffffffff header does not false-positive", func(t *testing.T) {
		payload := makeSMBGhostPayload(true)
		host, port := startSMBGhostTestServer(t, func(c net.Conn) {
			_, _ = c.Write(append([]byte{0xff, 0xff, 0xff, 0xff}, payload...))
		})

		vuln, err := detectSMBGhost(context.Background(), execID, host, port)
		require.Error(t, err)
		require.False(t, vuln)
	})

	t.Run("non-zero NetBIOS session type byte rejected", func(t *testing.T) {
		payload := makeSMBGhostPayload(true)
		host, port := startSMBGhostTestServer(t, func(c net.Conn) {
			_, _ = c.Write(append([]byte{0x01, 0x00, 0x00, byte(len(payload))}, payload...))
		})

		vuln, err := detectSMBGhost(context.Background(), execID, host, port)
		require.Error(t, err)
		require.False(t, vuln)
	})

	t.Run("oversized length rejected before reading payload", func(t *testing.T) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		host, port := startSMBGhostTestServer(t, func(c net.Conn) {
			// Direct TCP length = 0x100000 (1 MiB) > cap, then hold open without writing payload.
			_, _ = c.Write([]byte{0x00, 0x10, 0x00, 0x00})
			<-release
		})

		start := time.Now()
		vuln, err := detectSMBGhost(context.Background(), execID, host, port)
		require.Error(t, err)
		require.False(t, vuln)
		require.Less(t, time.Since(start), time.Second)
	})

	t.Run("truncated header returns error", func(t *testing.T) {
		host, port := startSMBGhostTestServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte{0x00, 0x00})
		})

		vuln, err := detectSMBGhost(context.Background(), execID, host, port)
		require.Error(t, err)
		require.False(t, vuln)
	})

	t.Run("length below minimum rejected", func(t *testing.T) {
		host, port := startSMBGhostTestServer(t, func(c net.Conn) {
			_, _ = c.Write(append([]byte{0x00, 0x00, 0x00, 0x10}, make([]byte, 0x10)...))
		})

		vuln, err := detectSMBGhost(context.Background(), execID, host, port)
		require.Error(t, err)
		require.False(t, vuln)
	})
}

func TestDetectSMBGhostRespectsContextCancellation(t *testing.T) {
	execID := "exec-smbghost-cancel"
	initSMBGhostTestExec(t, execID)

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	host, port := startSMBGhostTestServer(t, func(c net.Conn) {
		<-release
	})

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	vuln, err := detectSMBGhost(ctx, execID, host, port)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.False(t, vuln)
	require.Less(t, time.Since(start), time.Second)
}
