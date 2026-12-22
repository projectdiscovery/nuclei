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
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func initFTPTestContext(t *testing.T, execID string) context.Context {
	t.Helper()
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })
	return context.WithValue(context.Background(), "executionId", execID) //nolint:staticcheck
}

func generateTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	cert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func startMockFTPServer(t *testing.T, tlsCfg *tls.Config, implicitTLS bool) int {
	t.Helper()
	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockFTPConn(conn, tlsCfg)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port
}

func handleMockFTPConn(conn net.Conn, tlsCfg *tls.Config) {
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")

	r := bufio.NewReader(conn)
	var currentUser string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		parts := strings.SplitN(line, " ", 2)
		cmd := strings.ToUpper(parts[0])
		arg := ""
		if len(parts) > 1 {
			arg = parts[1]
		}

		switch cmd {
		case "AUTH":
			if strings.EqualFold(arg, "TLS") && tlsCfg != nil {
				_, _ = fmt.Fprint(conn, "234 Proceed with negotiation.\r\n")
				tlsConn := tls.Server(conn, tlsCfg)
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				conn = tlsConn
				r = bufio.NewReader(conn)
			} else {
				_, _ = fmt.Fprint(conn, "502 Command not implemented.\r\n")
			}
		case "USER":
			currentUser = arg
			_, _ = fmt.Fprint(conn, "331 Please specify the password.\r\n")
		case "PASS":
			if (currentUser == "anonymous") || (currentUser == "admin" && arg == "secret") {
				_, _ = fmt.Fprint(conn, "230 Login successful.\r\n")
			} else {
				_, _ = fmt.Fprint(conn, "530 Login incorrect.\r\n")
			}
		case "FEAT":
			_, _ = fmt.Fprint(conn, "211-Features:\r\n UTF8\r\n AUTH TLS\r\n211 End\r\n")
		case "SYST":
			_, _ = fmt.Fprint(conn, "215 UNIX Type: L8\r\n")
		case "STAT":
			_, _ = fmt.Fprint(conn, "211 Server status OK\r\n")
		case "QUIT":
			_, _ = fmt.Fprint(conn, "221 Goodbye.\r\n")
			return
		default:
			_, _ = fmt.Fprint(conn, "500 Unknown command.\r\n")
		}
	}
}

func TestRequestsHonourNetworkPolicy(t *testing.T) {
	execID := "ftp-deny"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID, ExcludeTargets: []string{"203.0.113.50"}}))
	t.Cleanup(func() { protocolstate.Close(execID) })
	ctx := context.WithValue(context.Background(), "executionId", execID) //nolint:staticcheck

	_, err := IsFTP(ctx, "203.0.113.50", 21)
	require.Error(t, err)

	_, err = GrabBanner(ctx, "203.0.113.50", 21)
	require.Error(t, err)

	_, err = IsAnonymousAllowed(ctx, "203.0.113.50", 21)
	require.Error(t, err)

	client := &Client{}
	_, err = client.Connect(ctx, "203.0.113.50", 21)
	require.Error(t, err)
}

func TestFTPClient_MockServer(t *testing.T) {
	ctx := initFTPTestContext(t, "ftp-mock-test")
	port := startMockFTPServer(t, nil, false)

	isFTP, err := IsFTP(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, isFTP)

	banner, err := GrabBanner(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.Equal(t, "mock-ftp Ready", banner)

	anon, err := IsAnonymousAllowed(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, anon)

	ok, err := CheckLogin(ctx, "127.0.0.1", port, "admin", "secret")
	require.NoError(t, err)
	require.True(t, ok)

	bad, err := CheckLogin(ctx, "127.0.0.1", port, "admin", "wrong")
	require.NoError(t, err)
	require.False(t, bad)

	client := &Client{}
	res, err := client.Connect(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, res.Success)
	require.Equal(t, 220, res.Code)
	require.False(t, res.TLSEnabled)
	t.Cleanup(func() { _ = client.Close() })

	feats, err := client.Features(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"UTF8", "AUTH TLS"}, feats)

	syst, err := client.Syst(ctx)
	require.NoError(t, err)
	require.Equal(t, "UNIX Type: L8", syst)

	cmdRes, err := client.Command(ctx, "STAT")
	require.NoError(t, err)
	require.True(t, cmdRes.Success)
	require.Equal(t, 211, cmdRes.Code)
	require.Equal(t, "Server status OK", cmdRes.Message)

	require.NoError(t, client.Close())
}

func TestFTPClient_StartTLSAndImplicitTLS(t *testing.T) {
	ctx := initFTPTestContext(t, "ftp-tls-test")
	tlsCfg := generateTestTLSConfig(t)

	// Explicit FTPS (AUTH TLS)
	startTLSPort := startMockFTPServer(t, tlsCfg, false)
	c1 := &Client{}
	res1, err := c1.Connect(ctx, "127.0.0.1", startTLSPort, ConnectOptions{StartTLS: true})
	require.NoError(t, err)
	require.True(t, res1.Success)
	require.True(t, res1.TLSEnabled)
	ok, err := c1.Login(ctx, "admin", "secret")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, c1.Close())

	// Implicit FTPS
	implicitPort := startMockFTPServer(t, tlsCfg, true)
	c2 := &Client{}
	res2, err := c2.Connect(ctx, "127.0.0.1", implicitPort, ConnectOptions{TLS: true})
	require.NoError(t, err)
	require.True(t, res2.Success)
	require.True(t, res2.TLSEnabled)
	ok, err = c2.Login(ctx, "admin", "secret")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, c2.Close())
}

func TestFTPClient_CRLFInjectionRejected(t *testing.T) {
	ctx := initFTPTestContext(t, "ftp-crlf-test")
	port := startMockFTPServer(t, nil, false)

	client := &Client{}
	_, err := client.Connect(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.Login(ctx, "admin\r\nQUIT", "secret")
	require.Error(t, err)
	_, err = client.Login(ctx, "admin", "secret\nQUIT")
	require.Error(t, err)
	_, err = client.Command(ctx, "STAT\r\nQUIT")
	require.Error(t, err)
}

func TestReadResponse_MultiLineAndBounds(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("220-Welcome\r\n220-Line 2\r\n220 Done\r\n"))
	code, msg, lines, err := readResponse(r)
	require.NoError(t, err)
	require.Equal(t, 220, code)
	require.Len(t, lines, 3)
	require.Equal(t, "Welcome\nLine 2\nDone", msg)

	bad := bufio.NewReader(strings.NewReader("abc invalid\r\n"))
	_, _, _, err = readResponse(bad)
	require.Error(t, err)

	oversized := bufio.NewReader(strings.NewReader("220 " + strings.Repeat("A", maxResponseBytes+10) + "\r\n"))
	_, _, _, err = readResponse(oversized)
	require.Error(t, err)

	noNewline := bufio.NewReaderSize(strings.NewReader("220-"+strings.Repeat("B", maxResponseBytes+4096)), 4096)
	_, _, _, err = readResponse(noNewline)
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeded maximum size")
}

func TestFTPClient_TimeoutInvalidatesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 slow-ftp Ready\r\n")
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "SLOW") {
				time.Sleep(250 * time.Millisecond)
				_, _ = fmt.Fprint(conn, "257 delayed-reply\r\n")
			}
		}
	}()

	ctx := initFTPTestContext(t, "ftp-timeout-test")
	port := ln.Addr().(*net.TCPAddr).Port

	client := &Client{}
	res, err := client.Connect(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, res.Success)

	shortCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	_, err = client.Command(shortCtx, "SLOW")
	require.Error(t, err)

	// Connection must be invalidated after timeout so subsequent commands do not read delayed replies.
	_, err = client.Command(ctx, "STAT")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not connected")
}

func TestIsFTP_NonFTPPortReturnsFalse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "SSH-2.0-OpenSSH_9.6\r\n")
	}()

	ctx := initFTPTestContext(t, "ftp-nonftp-test")
	isFTP, err := IsFTP(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.False(t, isFTP)
}

func TestFTPClient_Preliminary1yzReplies(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "LIST"):
				_, _ = fmt.Fprint(conn, "150 Opening data connection.\r\n")
				_, _ = fmt.Fprint(conn, "226 Transfer complete.\r\n")
			case strings.HasPrefix(line, "PWD"):
				_, _ = fmt.Fprint(conn, "257 \"/\" is current directory.\r\n")
			case strings.HasPrefix(line, "QUIT"):
				_, _ = fmt.Fprint(conn, "221 Goodbye.\r\n")
				return
			}
		}
	}()

	ctx := initFTPTestContext(t, "ftp-1yz-test")
	client := &Client{}
	res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.True(t, res.Success)
	t.Cleanup(func() { _ = client.Close() })

	listRes, err := client.Command(ctx, "LIST")
	require.NoError(t, err)
	require.Equal(t, 226, listRes.Code)

	pwdRes, err := client.Command(ctx, "PWD")
	require.NoError(t, err)
	require.Equal(t, 257, pwdRes.Code)
}

func TestFTPClient_StartTLSClosesOnNon220Greeting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	sawClientData := make(chan bool, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "421 Service not available.\r\n")
		buf := make([]byte, 16)
		n, _ := conn.Read(buf)
		sawClientData <- n > 0
	}()

	ctx := initFTPTestContext(t, "ftp-starttls-non220")
	client := &Client{}
	res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, ConnectOptions{StartTLS: true})
	require.NoError(t, err)
	require.False(t, res.Success)
	require.Equal(t, 421, res.Code)
	require.False(t, res.TLSEnabled)

	// Connection must be closed so Login cannot send plaintext credentials.
	_, err = client.Login(ctx, "admin", "secret")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not connected")
	require.False(t, <-sawClientData)
}

func TestFTPClient_ConnectClearsPreviousConnOnFailure(t *testing.T) {
	startPlainTarget := func(t *testing.T) (int, <-chan bool) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })

		sawPostGreetingData := make(chan bool, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				sawPostGreetingData <- false
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprint(conn, "220 target-a Ready\r\n")
			buf := make([]byte, 32)
			n, _ := conn.Read(buf)
			sawPostGreetingData <- n > 0
		}()
		return ln.Addr().(*net.TCPAddr).Port, sawPostGreetingData
	}

	t.Run("refused AUTH TLS clears prior plaintext connection", func(t *testing.T) {
		portA, sawDataA := startPlainTarget(t)

		lnB, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = lnB.Close() })
		go func() {
			conn, err := lnB.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprint(conn, "220 target-b Ready\r\n")
			r := bufio.NewReader(conn)
			_, _ = r.ReadString('\n') // AUTH TLS
			_, _ = fmt.Fprint(conn, "502 AUTH TLS not implemented\r\n")
		}()

		ctx := initFTPTestContext(t, "ftp-reconnect-refused-starttls")
		client := &Client{}
		t.Cleanup(func() { _ = client.Close() })

		res, err := client.Connect(ctx, "127.0.0.1", portA)
		require.NoError(t, err)
		require.True(t, res.Success)

		res, err = client.Connect(ctx, "127.0.0.1", lnB.Addr().(*net.TCPAddr).Port, ConnectOptions{StartTLS: true})
		require.NoError(t, err)
		require.False(t, res.Success)
		require.Equal(t, 502, res.Code)

		_, err = client.Login(ctx, "admin", "secret")
		require.Error(t, err)
		require.Contains(t, err.Error(), "not connected")
		require.False(t, <-sawDataA)
	})

	t.Run("dial error clears prior connection", func(t *testing.T) {
		portA, sawDataA := startPlainTarget(t)

		// Reserve and immediately close a port so dialing fails predictably.
		closedLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		closedPort := closedLn.Addr().(*net.TCPAddr).Port
		require.NoError(t, closedLn.Close())

		ctx := initFTPTestContext(t, "ftp-reconnect-dial-error")
		client := &Client{}
		t.Cleanup(func() { _ = client.Close() })

		res, err := client.Connect(ctx, "127.0.0.1", portA)
		require.NoError(t, err)
		require.True(t, res.Success)

		_, err = client.Connect(ctx, "127.0.0.1", closedPort)
		require.Error(t, err)

		_, err = client.Login(ctx, "admin", "secret")
		require.Error(t, err)
		require.Contains(t, err.Error(), "not connected")
		require.False(t, <-sawDataA)
	})
}

func TestIsFTP_SMTPGreetingReturnsFalse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 mail.example.com ESMTP Postfix\r\n")
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err == nil && strings.HasPrefix(strings.ToUpper(line), "SYST") {
			_, _ = fmt.Fprint(conn, "500 5.5.1 Command unrecognized\r\n")
		}
	}()

	ctx := initFTPTestContext(t, "ftp-smtp-greeting")
	isFTP, err := IsFTP(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.False(t, isFTP)
}

func TestFTPClient_ContextCancellationUnblocksRead(t *testing.T) {
	t.Run("connect greeting", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		accepted := make(chan struct{})
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			close(accepted)
			buf := make([]byte, 1)
			_, _ = conn.Read(buf)
		}()

		ctx := initFTPTestContext(t, "ftp-cancel-connect")
		cancelCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			client := &Client{}
			_, err := client.Connect(cancelCtx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, ConnectOptions{Timeout: 5})
			result <- err
		}()
		<-accepted
		time.Sleep(100 * time.Millisecond)
		cancel()
		select {
		case err := <-result:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("Connect did not return after context cancellation")
		}
	})

	t.Run("IsFTP greeting", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		accepted := make(chan struct{})
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			close(accepted)
			buf := make([]byte, 1)
			_, _ = conn.Read(buf)
		}()

		ctx := initFTPTestContext(t, "ftp-cancel-isftp")
		cancelCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := IsFTP(cancelCtx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
			result <- err
		}()
		<-accepted
		time.Sleep(100 * time.Millisecond)
		cancel()
		select {
		case err := <-result:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("IsFTP did not return after context cancellation")
		}
	})

	t.Run("command", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		received := make(chan struct{})
		release := make(chan struct{})
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
			if _, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
				close(received)
			}
			<-release
		}()

		ctx := initFTPTestContext(t, "ftp-cancel-command")
		client := &Client{}
		res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, ConnectOptions{Timeout: 5})
		require.NoError(t, err)
		require.True(t, res.Success)
		t.Cleanup(func() { _ = client.Close() })
		t.Cleanup(func() { close(release) })

		cancelCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := client.Command(cancelCtx, "STAT")
			result <- err
		}()
		<-received
		cancel()
		select {
		case err := <-result:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("Command did not return after context cancellation")
		}
	})
}

func TestFTPClient_PlainNon220ClosesConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	sawClientData := make(chan bool, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "421 Service not available.\r\n")
		buf := make([]byte, 32)
		n, _ := conn.Read(buf)
		sawClientData <- n > 0
	}()

	ctx := initFTPTestContext(t, "ftp-plain-non220")
	client := &Client{}
	res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.False(t, res.Success)
	require.Equal(t, 421, res.Code)

	_, err = client.Login(ctx, "admin", "secret")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not connected")
	require.False(t, <-sawClientData)
}

func TestReadResponse_RejectsUnterminatedReply(t *testing.T) {
	inputs := []string{
		"230 Logged in",
		"220-Welcome\r\n220 Done",
	}
	for _, input := range inputs {
		code, msg, lines, err := readResponse(bufio.NewReaderSize(strings.NewReader(input), 4096))
		require.Error(t, err, input)
		require.Zero(t, code, input)
		require.Empty(t, msg, input)
		require.Nil(t, lines, input)
	}
}

func TestFTPClient_LoginRejectsUnterminatedReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
		if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
			return
		}
		_, _ = fmt.Fprint(conn, "230 Logged in")
	}()

	ctx := initFTPTestContext(t, "ftp-unterminated-reply")
	client := &Client{}
	res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.True(t, res.Success)
	t.Cleanup(func() { _ = client.Close() })

	ok, err := client.Login(ctx, "admin", "secret")
	require.Error(t, err)
	require.False(t, ok)
}

type blockingDeadlineConn struct {
	net.Conn
	calls    atomic.Int32
	entered  chan struct{}
	release  chan struct{}
	finished atomic.Bool
}

func (b *blockingDeadlineConn) SetDeadline(time.Time) error {
	if b.calls.Add(1) == 2 {
		close(b.entered)
		<-b.release
		b.finished.Store(true)
	}
	return nil
}

func TestArmDeadline_WaitsForStartedCallback(t *testing.T) {
	conn := &blockingDeadlineConn{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	stop := armDeadline(ctx, conn, time.Second)

	cancel()
	<-conn.entered

	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()

	select {
	case <-stopped:
		t.Fatal("stop returned before started cancellation callback finished")
	case <-time.After(30 * time.Millisecond):
	}

	close(conn.release)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop did not return after cancellation callback finished")
	}
	require.True(t, conn.finished.Load())

	// Repeated stop calls must be safe and non-blocking.
	stop()
}

func TestIsFTP_FallbackWhenSYSTUnsupported(t *testing.T) {
	tests := []struct {
		name      string
		greeting  string
		responses map[string]string
		wantFTP   bool
	}{
		{
			name:     "SYST 502 falls back to FEAT 211",
			greeting: "220 hardened-ftp Ready\r\n",
			responses: map[string]string{
				"SYST": "502 Command not implemented\r\n",
				"FEAT": "211-Features:\r\n UTF8\r\n211 End\r\n",
			},
			wantFTP: true,
		},
		{
			name:     "SYST and FEAT 502 fall back to NOOP 200",
			greeting: "220 minimal-ftp Ready\r\n",
			responses: map[string]string{
				"SYST": "502 Command not implemented\r\n",
				"FEAT": "502 Command not implemented\r\n",
				"NOOP": "200 Command okay\r\n",
			},
			wantFTP: true,
		},
		{
			name:     "SMTP server replying 250 to NOOP is rejected",
			greeting: "220 mail.example.com ESMTP Postfix\r\n",
			responses: map[string]string{
				"SYST": "500 5.5.1 Command unrecognized\r\n",
				"FEAT": "500 5.5.1 Command unrecognized\r\n",
				"NOOP": "250 2.0.0 Ok\r\n",
			},
			wantFTP: false,
		},
		{
			name:     "SYST 530 falls back to FEAT 211",
			greeting: "220 ftp Ready\r\n",
			responses: map[string]string{
				"SYST": "530 Please login with USER and PASS.\r\n",
				"FEAT": "211-Features:\r\n UTF8\r\n211 End\r\n",
			},
			wantFTP: true,
		},
		{
			name:     "530 to every command before login is confirmed by USER 331",
			greeting: "220 locked-ftp Ready\r\n",
			responses: map[string]string{
				"SYST":           "530 Please login with USER and PASS.\r\n",
				"FEAT":           "530 Please login with USER and PASS.\r\n",
				"NOOP":           "530 Please login with USER and PASS.\r\n",
				"USER ANONYMOUS": "331 Please specify the password.\r\n",
			},
			wantFTP: true,
		},
		{
			name:     "SMTP server replying 530 to every command is rejected",
			greeting: "220 mail.example.com ESMTP\r\n",
			responses: map[string]string{
				"SYST":           "530 5.7.0 Must issue a STARTTLS command first\r\n",
				"FEAT":           "530 5.7.0 Must issue a STARTTLS command first\r\n",
				"NOOP":           "530 5.7.0 Must issue a STARTTLS command first\r\n",
				"USER ANONYMOUS": "530 5.7.0 Must issue a STARTTLS command first\r\n",
			},
			wantFTP: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })

			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = fmt.Fprint(conn, tt.greeting)
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.ToUpper(strings.TrimSpace(line))
					reply, ok := tt.responses[cmd]
					if !ok {
						return
					}
					_, _ = fmt.Fprint(conn, reply)
				}
			}()

			ctx := initFTPTestContext(t, "ftp-fallback-"+strings.ReplaceAll(tt.name, " ", "-"))
			isFTP, err := IsFTP(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
			require.NoError(t, err)
			require.Equal(t, tt.wantFTP, isFTP)
		})
	}
}

func TestIsFTP_SharesOneDeadlineAcrossProbes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	// Each reply arrives within a single probe timeout, but SYST and FEAT
	// together take longer than defaultTimeout.
	delay := defaultTimeout*6/10 + 100*time.Millisecond
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 slow-ftp Ready\r\n")
		r := bufio.NewReader(conn)
		replies := map[string]string{
			"SYST": "502 Command not implemented\r\n",
			"FEAT": "211-Features:\r\n UTF8\r\n211 End\r\n",
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			reply, ok := replies[strings.ToUpper(strings.TrimSpace(line))]
			if !ok {
				return
			}
			time.Sleep(delay)
			if _, err := fmt.Fprint(conn, reply); err != nil {
				return
			}
		}
	}()

	ctx := initFTPTestContext(t, "ftp-shared-deadline")
	start := time.Now()
	isFTP, err := IsFTP(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.False(t, isFTP)
	require.Less(t, time.Since(start), defaultTimeout+2*time.Second)
}

func TestFTPClient_LoginUSER202RejectedAndPASS202Accepted(t *testing.T) {
	t.Run("USER 202 is rejected", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })

		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
			if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
				return
			}
			_, _ = fmt.Fprint(conn, "202 Command not implemented, superfluous at this site.\r\n")
		}()

		ctx := initFTPTestContext(t, "ftp-user-202")
		client := &Client{}
		res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
		require.NoError(t, err)
		require.True(t, res.Success)
		t.Cleanup(func() { _ = client.Close() })

		ok, err := client.Login(ctx, "admin", "secret")
		require.Error(t, err)
		require.False(t, ok)
	})

	t.Run("PASS 202 is accepted", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })

		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
			r := bufio.NewReader(conn)
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = fmt.Fprint(conn, "331 Password required.\r\n")
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = fmt.Fprint(conn, "202 Command not implemented, superfluous at this site.\r\n")
		}()

		ctx := initFTPTestContext(t, "ftp-pass-202")
		client := &Client{}
		res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
		require.NoError(t, err)
		require.True(t, res.Success)
		t.Cleanup(func() { _ = client.Close() })

		ok, err := client.Login(ctx, "admin", "secret")
		require.NoError(t, err)
		require.True(t, ok)
	})
}

// A 1yz reply is preliminary (RFC 959 4.2): the greeting that follows it is the
// server's answer, so Connect and IsFTP must not decide on the preliminary one.
func TestFTPConnectSkipsPreliminaryGreeting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "120 Service ready in 2 minutes.\r\n")
		_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "QUIT") {
				_, _ = fmt.Fprint(conn, "221 Goodbye.\r\n")
				return
			}
		}
	}()

	ctx := initFTPTestContext(t, "ftp-preliminary-greeting")
	client := &Client{}
	res, err := client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	require.True(t, res.Success, "connect must read past the preliminary reply")
	require.Equal(t, 220, res.Code)
	t.Cleanup(func() { _ = client.Close() })
}

// IsFTP falls back to the next probe when a server refuses SYST, including the
// syntax and parameter refusals a server may answer with.
func TestIsFTPProbesFeatureWhenSystIsRefused(t *testing.T) {
	for _, refusal := range []string{"501 SYST requires a parameter.\r\n", "504 SYST not implemented for that parameter.\r\n", "202 SYST superfluous.\r\n"} {
		refusal := refusal
		t.Run(strings.TrimSpace(refusal), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })

			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "SYST"):
						_, _ = fmt.Fprint(conn, refusal)
					case strings.HasPrefix(line, "FEAT"):
						_, _ = fmt.Fprint(conn, "211-Features:\r\n UTF8\r\n211 End\r\n")
					default:
						return
					}
				}
			}()

			ok, err := IsFTP(initFTPTestContext(t, "ftp-syst-refused"), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
			require.NoError(t, err)
			require.True(t, ok, "a server refusing SYST is still FTP when it answers FEAT")
		})
	}
}

// A positive intermediate reply means the server awaits more input, so a
// command answered with 331 is not a successful command.
func TestFTPCommandDoesNotReportIntermediateReplyAsSuccess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 mock-ftp Ready\r\n")
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "USER"):
				_, _ = fmt.Fprint(conn, "331 Password required for user.\r\n")
			case strings.HasPrefix(line, "QUIT"):
				_, _ = fmt.Fprint(conn, "221 Goodbye.\r\n")
				return
			}
		}
	}()

	ctx := initFTPTestContext(t, "ftp-intermediate-reply")
	client := &Client{}
	_, err = client.Connect(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	res, err := client.Command(ctx, "USER anonymous")
	require.NoError(t, err)
	require.Equal(t, 331, res.Code)
	require.False(t, res.Success, "331 awaits a password, it is not a finished command")
}
