package ftp

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// initFTPTestContextWithSNI initializes a scan that sets -sni.
func initFTPTestContextWithSNI(t *testing.T, execID, sni string) context.Context {
	t.Helper()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID, SNI: sni}))
	t.Cleanup(func() { protocolstate.Close(execID) })
	return context.WithValue(context.Background(), "executionId", execID) //nolint:staticcheck
}

// serveTLSHello records the name the client offers in its ClientHello.
func serveTLSHello(t *testing.T) (int, <-chan string) {
	t.Helper()

	seen := make(chan string, 1)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: generateTestTLSConfig(t).Certificates,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case seen <- hello.ServerName:
			default:
			}
			return nil, nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(time.Minute))
		_ = conn.(*tls.Conn).Handshake()
	}()

	return listener.Addr().(*net.TCPAddr).Port, seen
}

// A scan that sets -sni means it: the explicit TLS upgrade offers that name, not
// the host, or a server that serves only the configured name refuses the
// handshake. The implicit path gets the same name from the dialer.
func TestUpgradeTLSOffersTheScanSNI(t *testing.T) {
	port, seen := serveTLSHello(t)
	ctx := initFTPTestContextWithSNI(t, "exec-ftp-sni", "ftp.internal")

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	tlsConn, err := upgradeTLS(ctx, conn, "203.0.113.10", true)
	require.NoError(t, err)
	_ = tlsConn.Close()

	require.Equal(t, "ftp.internal", <-seen, "the scan's override is the name offered")
}

// Without an override the handshake keeps naming the host.
func TestUpgradeTLSFallsBackToTheHost(t *testing.T) {
	port, seen := serveTLSHello(t)
	ctx := initFTPTestContext(t, "exec-ftp-no-sni")

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	tlsConn, err := upgradeTLS(ctx, conn, "ftp.example", true)
	require.NoError(t, err)
	_ = tlsConn.Close()

	require.Equal(t, "ftp.example", <-seen)
}

// serveTLSHelloWithProtocols records the application protocols the client offers.
func serveTLSHelloWithProtocols(t *testing.T) (int, <-chan []string) {
	t.Helper()

	seen := make(chan []string, 1)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: generateTestTLSConfig(t).Certificates,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case seen <- hello.SupportedProtos:
			default:
			}
			return nil, nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(time.Minute))
		_ = conn.(*tls.Conn).Handshake()
	}()

	return listener.Addr().(*net.TCPAddr).Port, seen
}

// An FTP handshake offers no application protocol: http/1.1 in ALPN belongs to
// a web handshake, and a server that refuses the offer fails the upgrade before
// authentication.
func TestUpgradeTLSOffersNoALPN(t *testing.T) {
	port, seen := serveTLSHelloWithProtocols(t)
	ctx := initFTPTestContext(t, "exec-ftp-alpn")

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	tlsConn, err := upgradeTLS(ctx, conn, "127.0.0.1", true)
	require.NoError(t, err)
	_ = tlsConn.Close()

	require.Empty(t, <-seen, "an FTP handshake offers no protocol at all")
}

// serveProbeReplies answers the greeting and then each command from the script,
// refusing anything the script does not name.
func serveProbeReplies(t *testing.T, greeting []string, answers map[string]string) int {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for _, line := range greeting {
			if _, err := conn.Write([]byte(line + "\r\n")); err != nil {
				return
			}
		}
		reader := bufio.NewReader(conn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			reply, ok := answers[strings.TrimRight(line, "\r\n")]
			if !ok {
				reply = "500 command not understood"
			}
			if _, err := conn.Write([]byte(reply + "\r\n")); err != nil {
				return
			}
		}
	}()

	return listener.Addr().(*net.TCPAddr).Port
}

// SMTP greets with 220 and answers NOOP with 250, so only FTP's own completion
// to a probe identifies the service.
func TestIsFTPRejectsAServiceThatAnswersNoopWith250(t *testing.T) {
	port := serveProbeReplies(t, []string{"220 mail.example ESMTP"}, map[string]string{
		"SYST": "500 unrecognized",
		"FEAT": "500 unrecognized",
		"NOOP": "250 ok",
	})
	ctx := initFTPTestContext(t, "exec-ftp-smtp-noop")

	ok, err := IsFTP(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.False(t, ok, "a 250 to NOOP is SMTP, not FTP")
}
