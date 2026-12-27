package ftp

import (
	"bufio"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// serveReplies runs one scripted conversation: the greeting is written as soon
// as the connection arrives, and each command is answered with the reply the
// script gives it. An unknown command is refused, so a test that forgets one
// fails on the refusal instead of hanging.
func serveReplies(t *testing.T, greeting []string, answers map[string]string) int {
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

// A server that sends 120 before its 220 greeting has not answered yet: the
// connection is established by the 220 that follows it (RFC 959 4.2).
func TestConnectReadsTheGreetingAfterAPreliminaryReply(t *testing.T) {
	port := serveReplies(t, []string{"120 service ready in 2 minutes", "220 mock ftp"}, nil)
	ctx := initFTPTestContext(t, "exec-ftp-120-connect")

	client := &Client{}
	t.Cleanup(func() { _ = client.Close() })

	res, err := client.Connect(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, res.Success, "the 220 after the 120 is the greeting")
	require.Equal(t, 220, res.Code)
	require.Equal(t, "mock ftp", res.Banner)
}

// IsFTP reads past a preliminary greeting too: a 120 followed by 220 is an FTP
// server, and the probe that follows decides it.
func TestIsFTPReadsPastAPreliminaryGreeting(t *testing.T) {
	port := serveReplies(t, []string{"120 service ready", "220 mock ftp"}, map[string]string{
		"SYST": "215 UNIX Type: L8",
	})
	ctx := initFTPTestContext(t, "exec-ftp-120-isfp")

	ok, err := IsFTP(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, ok, "the 220 after the 120 is the greeting, and SYST answers 215")
}

// A probe refused with "not implemented here" says nothing about the next one:
// SYST answered 504 still leaves FEAT to answer 211.
func TestIsFTPTriesTheNextProbeAfterASyntaxError(t *testing.T) {
	port := serveReplies(t, []string{"220 mock ftp"}, map[string]string{
		"SYST": "504 command not implemented",
		"FEAT": "211-Features:\r\n UTF8\r\n211 End",
	})
	ctx := initFTPTestContext(t, "exec-ftp-501-probes")

	ok, err := IsFTP(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, ok, "FEAT answers 211 after SYST is refused")
}

// Every "this command is not usable here" reply moves on to the next probe:
// 202 superfluous, 501 parameter error, 504 not implemented.
func TestIsFTPTriesTheNextProbeAfterAnUnusableReply(t *testing.T) {
	for _, reply := range []string{
		"202 Command not implemented, superfluous at this site",
		"501 syntax error in parameters",
		"504 command not implemented for that parameter",
	} {
		t.Run(reply[:3], func(t *testing.T) {
			port := serveReplies(t, []string{"220 mock ftp"}, map[string]string{
				"SYST": reply,
				"FEAT": "211-Features:\r\n UTF8\r\n211 End",
			})
			ctx := initFTPTestContext(t, "exec-ftp-unusable-"+reply[:3])

			ok, err := IsFTP(ctx, "127.0.0.1", port)
			require.NoError(t, err)
			require.True(t, ok, "FEAT answers 211 after SYST answers %s", reply[:3])
		})
	}
}

// A probe answered 120 before its final reply is decided on the final reply.
func TestIsFTPReadsPastAPreliminaryProbeReply(t *testing.T) {
	port := serveReplies(t, []string{"220 mock ftp"}, map[string]string{
		"SYST": "120 wait\r\n215 UNIX Type: L8",
	})
	ctx := initFTPTestContext(t, "exec-ftp-120-probe")

	ok, err := IsFTP(ctx, "127.0.0.1", port)
	require.NoError(t, err)
	require.True(t, ok, "the 215 after the 120 answers SYST")
}

// RNFR is answered 350 when accepted: the command succeeded, RNTO follows.
func TestCommandReportsRNFRAcceptedAsSuccess(t *testing.T) {
	port := serveReplies(t, []string{"220 mock ftp"}, map[string]string{
		"RNFR /old": "350 ready for RNTO",
		"RNFR /bad": "550 no such file",
	})
	ctx := initFTPTestContext(t, "exec-ftp-350-command")

	client := &Client{}
	t.Cleanup(func() { _ = client.Close() })
	_, err := client.Connect(ctx, "127.0.0.1", port)
	require.NoError(t, err)

	ok, err := client.Command(ctx, "RNFR /old")
	require.NoError(t, err)
	require.True(t, ok.Success)

	bad, err := client.Command(ctx, "RNFR /bad")
	require.NoError(t, err)
	require.False(t, bad.Success)
}

// A 3yz reply asks for more information, so the command has not completed: USER
// answered 331 is the server asking for the password, not a success.
func TestCommandDoesNotReportAPasswordPromptAsSuccess(t *testing.T) {
	port := serveReplies(t, []string{"220 mock ftp"}, map[string]string{
		"USER anonymous": "331 password required",
		"NOOP":           "200 ok",
	})
	ctx := initFTPTestContext(t, "exec-ftp-331-command")

	client := &Client{}
	t.Cleanup(func() { _ = client.Close() })
	_, err := client.Connect(ctx, "127.0.0.1", port)
	require.NoError(t, err)

	prompt, err := client.Command(ctx, "USER anonymous")
	require.NoError(t, err)
	require.Equal(t, 331, prompt.Code)
	require.False(t, prompt.Success, "the server asked for the password, so USER has not completed")

	done, err := client.Command(ctx, "NOOP")
	require.NoError(t, err)
	require.Equal(t, 200, done.Code)
	require.True(t, done.Success, "a 200 is a completed command")
}
