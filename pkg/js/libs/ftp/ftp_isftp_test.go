package ftp

import (
	"context"
	"net"
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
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

// TestExplicitHandshakeUsesTheScanSNI pins that the AUTH TLS upgrade offers the
// scan's SNI override, which is what the implicit path already does.
func TestExplicitHandshakeUsesTheScanSNI(t *testing.T) {
	const execID = "exec-ftp-sni-override"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID, SNI: "ftp.internal"}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	runtime := goja.New()
	runtime.SetContextValue("executionId", execID)
	client := &Client{nj: utils.NewNucleiJS(runtime), host: "203.0.113.10", port: "21"}

	require.Equal(t, "ftp.internal", client.serverName(), "the scan's override wins over the host")
	require.Equal(t, "ftp.internal", tlsConfigFor(client.serverName()).ServerName)
}

// TestExplicitHandshakeFallsBackToTheHost pins the fallback when the scan sets
// no override.
func TestExplicitHandshakeFallsBackToTheHost(t *testing.T) {
	const execID = "exec-ftp-no-sni"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: execID}))
	t.Cleanup(func() { protocolstate.Close(execID) })

	runtime := goja.New()
	runtime.SetContextValue("executionId", execID)
	client := &Client{nj: utils.NewNucleiJS(runtime), host: "ftp.example", port: "21"}

	require.Equal(t, "ftp.example", client.serverName())
}
