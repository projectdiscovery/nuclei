package ssh_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	libssh "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/ssh"
	"github.com/zmap/zgrab2/lib/ssh"
)

// startHangingServer accepts testUser, opens session channels and never answers
// exec requests. closed counts finished server-side connections.
func startHangingServer(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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

	closed := new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close(); closed.Add(1) }()
				_, chans, reqs, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					c, creqs, err := ch.Accept()
					if err != nil {
						continue
					}
					go func() {
						for range creqs { // never reply to exec
						}
					}()
					_ = c
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, closed
}

func TestRunHonorsSetTimeout(t *testing.T) {
	port, _ := startHangingServer(t)
	client := &libssh.SSHClient{}
	client.SetTimeout(1)
	connect(t, client, "127.0.0.1", port)
	defer closeClient(t, client)

	begin := time.Now()
	_, err := client.Run("sleep 1000")
	if err == nil {
		t.Fatal("Run() on a server that never answers succeeded")
	}
	if d := time.Since(begin); d > 4*time.Second {
		t.Fatalf("Run took %s with SetTimeout(1)", d)
	}
}

func TestReconnectClosesPreviousConnection(t *testing.T) {
	port, closed := startHangingServer(t)
	client := &libssh.SSHClient{}
	connect(t, client, "127.0.0.1", port)
	connect(t, client, "127.0.0.1", port)
	defer closeClient(t, client)

	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("first connection was leaked when the client reconnected")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
