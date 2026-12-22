package ftp

import (
	"context"
	"net"
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// TestClientIsNotFTPWhenNoopCompletesWith250 pins that an SMTP service, which
// greets with 220 and answers NOOP with 250, is not identified as FTP.
func TestClientIsNotFTPWhenNoopCompletesWith250(t *testing.T) {
	const execID = "exec-ftp-smtp-noop"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	address := serveFTP(t, []string{"220 mail.example ESMTP", "250 ok"}, nil)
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
	require.False(t, response.IsFTP, "a 250 completion to NOOP is SMTP, not FTP")
	require.Equal(t, 250, response.Code)
}

// TestExplicitTLSHandshakeOffersNoALPN pins that the FTPS upgrade does not
// offer the HTTP protocols the default TLS configuration carries.
func TestExplicitTLSHandshakeOffersNoALPN(t *testing.T) {
	require.Empty(t, tlsConfigFor("ftp.example").NextProtos,
		"an FTP handshake offers no application protocol")
}
