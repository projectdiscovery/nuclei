package ssh_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"

	libssh "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/ssh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/zmap/zgrab2/lib/ssh"
)

const (
	testUser     = "user"
	testPassword = "secret"
)

var errAccessDenied = errors.New("access denied")

func TestCloseWithoutConnection(t *testing.T) {
	t.Parallel()

	host, port := startServer(t)

	tests := map[string]func(t *testing.T, client *libssh.SSHClient){
		"never connected": func(*testing.T, *libssh.SSHClient) {},
		"failed connect": func(t *testing.T, client *libssh.SSHClient) {
			t.Helper()

			_, err := client.Connect(executionContext(t), host, port, testUser, "wrong")
			if err == nil {
				t.Fatal("Connect() with a wrong password succeeded")
			}
		},
		"already closed": func(t *testing.T, client *libssh.SSHClient) {
			t.Helper()

			connect(t, client, host, port)
			closeClient(t, client)
		},
	}
	for name, setup := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := new(libssh.SSHClient)
			setup(t, client)
			closeClient(t, client)

			_, err := client.Run(t.Context(), "id")
			if err == nil || !strings.Contains(err.Error(), "no connection") {
				t.Errorf("Run() error = %v, want no connection", err)
			}
		})
	}
}

func TestCloseConnected(t *testing.T) {
	t.Parallel()

	host, port := startServer(t)
	client := new(libssh.SSHClient)
	connect(t, client, host, port)
	closeClient(t, client)
}

func TestConnectIPv6(t *testing.T) {
	t.Parallel()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}

	ip, port := serveSSH(t, listener)

	for _, host := range []string{ip, "[" + ip + "]"} {
		t.Run("Connect/"+host, func(t *testing.T) {
			t.Parallel()

			client := new(libssh.SSHClient)
			connect(t, client, host, port)
			closeClient(t, client)
		})
		t.Run("ConnectSSHInfoMode/"+host, func(t *testing.T) {
			t.Parallel()

			_, err := new(libssh.SSHClient).ConnectSSHInfoMode(executionContext(t), host, port)
			if err != nil {
				t.Fatalf("ConnectSSHInfoMode() error = %v", err)
			}
		})
	}
}

func connect(t *testing.T, client *libssh.SSHClient, host string, port int) {
	t.Helper()

	_, err := client.Connect(executionContext(t), host, port, testUser, testPassword)
	if err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
}

func closeClient(t *testing.T, client *libssh.SSHClient) {
	t.Helper()

	closed, err := client.Close()
	if err != nil || !closed {
		t.Fatalf("Close() = %v, %v; want true, nil", closed, err)
	}
}

func executionContext(t *testing.T) context.Context {
	t.Helper()

	// dials fail closed for an execution without dialers
	if err := protocolstate.Init(&types.Options{ExecutionId: t.Name()}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { protocolstate.Close(t.Name()) })
	return context.WithValue(t.Context(), "executionId", t.Name()) //nolint:staticcheck // Connect reads this string key.
}

// startServer serves SSH on a loopback port and accepts only
// testUser with testPassword. It rejects every channel.
func startServer(t *testing.T) (string, int) {
	t.Helper()

	return startServerOn(t, "127.0.0.1:0")
}

// startServerOn serves SSH at the requested loopback address and rejects channels.
func startServerOn(t *testing.T, address string) (string, int) {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}

	return serveSSH(t, listener)
}

// serveSSH serves SSH on listener and returns its host and port.
func serveSSH(t *testing.T, listener net.Listener) (string, int) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}

	config := new(ssh.ServerConfig)
	config.PasswordCallback = checkPassword
	config.AddHostKey(signer)

	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go serve(conn, config)
		}
	}()

	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %v is not TCP", listener.Addr())
	}

	return addr.IP.String(), addr.Port
}

func checkPassword(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	if conn.User() != testUser || string(password) != testPassword {
		return nil, errAccessDenied
	}

	return new(ssh.Permissions), nil
}

func serve(conn net.Conn, config *ssh.ServerConfig) {
	defer func() { _ = conn.Close() }()

	_, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}

	go ssh.DiscardRequests(reqs)

	for ch := range chans {
		_ = ch.Reject(ssh.Prohibited, "test server")
	}
}

// TestSSHInfoIPv6Hosts checks real handshakes for both accepted IPv6 host forms.
func TestSSHInfoIPv6Hosts(t *testing.T) {
	probe, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = probe.Close()

	host, port := startServerOn(t, "[::1]:0")
	for _, target := range []string{host, "[" + host + "]"} {
		t.Run(target, func(t *testing.T) {
			info, err := new(libssh.SSHClient).ConnectSSHInfoMode(executionContext(t), target, port)
			if err != nil {
				t.Fatalf("ConnectSSHInfoMode(%q) error = %v", target, err)
			}
			if info == nil || info.ServerID == nil || info.ServerID.Raw == "" {
				t.Fatalf("missing SSH server information: %+v", info)
			}
		})
	}
}
