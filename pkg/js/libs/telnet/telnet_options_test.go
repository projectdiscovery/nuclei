package telnet

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestTelnetTimeout(t *testing.T) {
	if got := telnetTimeout(2); got != 2*time.Second {
		t.Fatalf("timeout = %s, want 2s", got)
	}
	if got := telnetTimeout(0); got != 10*time.Second {
		t.Fatalf("default timeout = %s, want 10s", got)
	}
}

func TestConnectWithOptionsValidatesTarget(t *testing.T) {
	connected, err := (&TelnetClient{}).ConnectWithOptions(context.Background(), TelnetOptions{Port: 23})
	if connected || err == nil || err.Error() != "invalid host or port" {
		t.Fatalf("expected invalid target error, got connected=%t err=%v", connected, err)
	}
}

func TestConnectWithOptionsDeniesRestrictedLocalHostBeforeDial(t *testing.T) {
	executionID := t.Name()
	if err := protocolstate.Init(&types.Options{
		ExecutionId:                executionID,
		RestrictLocalNetworkAccess: true,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { protocolstate.Close(executionID) })

	ctx := context.WithValue(context.Background(), "executionId", executionID) // nolint:staticcheck
	connected, err := (&TelnetClient{}).ConnectWithOptions(ctx, TelnetOptions{
		Host: "127.0.0.1", Port: 23, Timeout: 1,
	})
	if connected || err == nil || !strings.Contains(err.Error(), "network policy") {
		t.Fatalf("expected network-policy denial before dialing, got connected=%t err=%v", connected, err)
	}
}

func TestConnectWithOptionsAppliesTimeoutAboveTenSecondsToAuth(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		time.Sleep(10500 * time.Millisecond)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		if _, err := conn.Write([]byte("login: ")); err != nil {
			return
		}
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		if _, err := conn.Write([]byte("Password: ")); err != nil {
			return
		}
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		_, _ = conn.Write([]byte("\r\nrouter$ "))
	}()

	executionID := "telnet-timeout-" + strings.ReplaceAll(t.Name(), "/", "-")
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })
	ctx := context.WithValue(context.Background(), "executionId", executionID) // nolint:staticcheck

	connected, err := (&TelnetClient{}).ConnectWithOptions(ctx, TelnetOptions{
		Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port,
		Username: "admin", Password: "secret", Timeout: 15,
	})
	require.NoError(t, err)
	require.True(t, connected)
}
