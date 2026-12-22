package ftp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// testCert returns a certificate for 127.0.0.1 that a test can serve.
func testCert(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveFTP runs one scripted FTP conversation and returns its address. The
// script is a list of replies, one per command the client sends.
func serveFTP(t *testing.T, replies []string, upgrade func(net.Conn) net.Conn) string {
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

		reader := bufio.NewReader(conn)
		for i, reply := range replies {
			// The greeting goes out before the client says anything; every
			// later reply answers one command.
			if i > 0 {
				if _, err := reader.ReadString('\n'); err != nil {
					return
				}
			}
			if _, err := conn.Write([]byte(reply + "\r\n")); err != nil {
				return
			}
			if upgrade != nil && strings.HasPrefix(reply, "234") {
				conn = upgrade(conn)
				if conn == nil {
					return
				}
				reader = bufio.NewReader(conn)
			}
		}
	}()

	return listener.Addr().String()
}

func dialTest(t *testing.T, address string, useTLS bool) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", address)
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if !useTLS {
		return conn
	}
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	require.NoError(t, tlsConn.Handshake())
	return tlsConn
}

func TestLoginSucceeds(t *testing.T) {
	address := serveFTP(t, []string{"220 test server", "331 password please", "230 logged in", "221 bye"}, nil)

	conn := dialTest(t, address, false)
	defer func() { _ = conn.Close() }()

	result, err := loginOn(context.Background(), conn, "anonymous", "anonymous@", false, "")
	require.NoError(t, err)
	require.True(t, result.Success)
	require.Equal(t, 230, result.Code)
	require.Equal(t, "test server", result.Banner)
	require.False(t, result.TLS)
}

func TestLoginReportsARejectedPassword(t *testing.T) {
	address := serveFTP(t, []string{"220 test server", "331 password please", "530 login incorrect", "221 bye"}, nil)

	conn := dialTest(t, address, false)
	defer func() { _ = conn.Close() }()

	result, err := loginOn(context.Background(), conn, "user", "wrong", false, "")
	require.NoError(t, err)
	require.False(t, result.Success)
	require.Equal(t, 530, result.Code)
}

func TestLoginUpgradesWithAuthTLS(t *testing.T) {
	certificate := testCert(t)
	address := serveFTP(t, []string{"220 test server", "234 start tls", "331 password please", "230 logged in", "221 bye"},
		func(conn net.Conn) net.Conn {
			return tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}})
		})

	conn := dialTest(t, address, false)
	defer func() { _ = conn.Close() }()

	result, err := loginOn(context.Background(), conn, "user", "pass", true, "127.0.0.1")
	require.NoError(t, err)
	require.True(t, result.Success)
	require.True(t, result.TLS, "the credentials went over TLS")
}

func TestLoginOverImplicitTLS(t *testing.T) {
	certificate := testCert(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		for i, reply := range []string{"220 test server", "331 password please", "230 logged in", "221 bye"} {
			if i > 0 {
				if _, err := reader.ReadString('\n'); err != nil {
					return
				}
			}
			if _, err := conn.Write([]byte(reply + "\r\n")); err != nil {
				return
			}
		}
	}()

	conn := dialTest(t, listener.Addr().String(), true)
	defer func() { _ = conn.Close() }()

	result, err := loginOn(context.Background(), conn, "user", "pass", false, "")
	require.NoError(t, err)
	require.True(t, result.Success)
}

// A server that never stops talking must end the read instead of growing it.
func TestReplyIsBounded(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// A multiline reply with no end: the budget, not the server, ends it.
		for {
			if _, err := conn.Write([]byte("200-" + strings.Repeat("a", 512) + "\r\n")); err != nil {
				return
			}
		}
	}()

	conn := dialTest(t, listener.Addr().String(), false)
	defer func() { _ = conn.Close() }()

	_, _, err = newReplies(conn).read()
	require.Error(t, err, "an endless reply is cut off")
	require.Contains(t, err.Error(), "exceeded")
}

// The client is created from the JS runtime the way a template creates it, and
// dials through the scan's fastdialer.
func TestClientIsFTPFromTheRuntime(t *testing.T) {
	const execID = "exec-ftp-runtime"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	address := serveFTP(t, []string{"220 test server", "200 noop ok"}, nil)
	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)

	runtime := goja.New()
	runtime.SetContextValue("executionId", execID)
	runtime.SetContextValue("ctx", context.Background())

	obj, err := runtime.New(runtime.ToValue(NewFTPClient), runtime.ToValue(host), runtime.ToValue(port))
	require.NoError(t, err)
	client, ok := obj.Export().(*Client)
	require.True(t, ok)

	response, err := client.IsFTP()
	require.NoError(t, err)
	require.True(t, response.IsFTP)
	require.Equal(t, "test server", response.Banner)
	require.Equal(t, 200, response.Code, "the NOOP completion is what identifies the service")
}

// A template writes the port as a number, which the runtime passes as an int64.
func TestClientAcceptsANumericPort(t *testing.T) {
	const execID = "exec-ftp-numeric-port"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	address := serveFTP(t, []string{"220 test server", "200 noop ok"}, nil)
	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	portInt, err := strconv.Atoi(port)
	require.NoError(t, err)

	runtime := goja.New()
	runtime.SetContextValue("executionId", execID)
	runtime.SetContextValue("ctx", context.Background())

	obj, err := runtime.New(runtime.ToValue(NewFTPClient), runtime.ToValue(host), runtime.ToValue(portInt))
	require.NoError(t, err)
	client, ok := obj.Export().(*Client)
	require.True(t, ok)
	require.Equal(t, strconv.Itoa(portInt), client.port)

	response, err := client.IsFTP()
	require.NoError(t, err)
	require.True(t, response.IsFTP)
}

// A busy server sends 120 before its 220 greeting; the greeting is the 220.
func TestPreliminaryReplyIsNotTheGreeting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// The preliminary notice and the greeting both go out unprompted.
		if _, err := conn.Write([]byte("120 service ready in 2 minutes\r\n220 test server\r\n")); err != nil {
			return
		}
		reader := bufio.NewReader(conn)
		for _, reply := range []string{"331 password please", "230 logged in", "221 bye"} {
			if _, err := reader.ReadString('\n'); err != nil {
				return
			}
			if _, err := conn.Write([]byte(reply + "\r\n")); err != nil {
				return
			}
		}
	}()

	conn := dialTest(t, listener.Addr().String(), false)
	defer func() { _ = conn.Close() }()

	result, err := loginOn(context.Background(), conn, "user", "pass", false, "")
	require.NoError(t, err)
	require.True(t, result.Success)
	require.Equal(t, "test server", result.Banner)
}

// An implicit TLS login reports the TLS it used, not only the explicit upgrade.
func TestImplicitTLSIsReported(t *testing.T) {
	certificate := testCert(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		for i, reply := range []string{"220 test server", "331 password please", "230 logged in", "221 bye"} {
			if i > 0 {
				if _, err := reader.ReadString('\n'); err != nil {
					return
				}
			}
			if _, err := conn.Write([]byte(reply + "\r\n")); err != nil {
				return
			}
		}
	}()

	conn := dialTest(t, listener.Addr().String(), true)
	defer func() { _ = conn.Close() }()

	result, err := loginOn(context.Background(), conn, "user", "pass", false, "")
	require.NoError(t, err)
	require.True(t, result.Success)

	// The client marks the implicit handshake on the response it returns.
	implicit := loginResponseWithTLS(result, true)
	require.True(t, implicit.TLS)
}

// A credential carrying a line break would end the command and start another.
func TestCredentialLineBreaksAreRejected(t *testing.T) {
	require.True(t, validCredential("anonymous"))
	require.True(t, validCredential("pass word"))
	require.False(t, validCredential("anonymous\r\nQUIT"))
	require.False(t, validCredential("pass\nQUIT"))
}

// The byte budget belongs to one reply, not to the conversation: a login whose
// replies are each well under the limit must not run out of budget part way
// through because their total is over it.
func TestEachReplyGetsTheFullBudget(t *testing.T) {
	long := strings.Repeat("x", 8*1024)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		for i, reply := range []string{"220 " + long, "331 " + long, "230 " + long, "221 " + long} {
			if i > 0 {
				if _, err := reader.ReadString('\n'); err != nil {
					return
				}
			}
			if _, err := conn.Write([]byte(reply + "\r\n")); err != nil {
				return
			}
		}
	}()

	conn := dialTest(t, listener.Addr().String(), false)
	defer func() { _ = conn.Close() }()

	result, err := loginOn(context.Background(), conn, "user", "pass", false, "")
	require.NoError(t, err, "each reply fits the budget on its own")
	require.True(t, result.Success)
}
