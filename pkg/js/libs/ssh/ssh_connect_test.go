package ssh_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"testing"
	"time"

	sshlib "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/ssh"
	"github.com/zmap/zgrab2/lib/ssh"
)

func TestConnectCancellation(t *testing.T) {
	peer := newSilentSSHPeer(t)
	ctx, cancel := context.WithCancel(executionContext(t))
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := (&sshlib.SSHClient{}).Connect(ctx, "127.0.0.1", peer.port(), testUser, testPassword)
		done <- err
	}()
	peer.waitAccepted(t)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Connect succeeded against a silent peer")
		}
	case <-time.After(time.Second):
		t.Fatal("Connect still running 1s after the context was canceled")
	}
}

func TestConnectHonorsSetTimeout(t *testing.T) {
	peer := newSilentSSHPeer(t)
	client := &sshlib.SSHClient{}
	client.SetTimeout(1)
	done := make(chan error, 1)
	go func() {
		_, err := client.Connect(executionContext(t), "127.0.0.1", peer.port(), testUser, testPassword)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Connect succeeded against a silent peer")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Connect ignored SetTimeout(1): still running after 4s")
	}
}

// A server that authenticates but never answers the channel open must not hold
// Run forever once Connect has cleared the handshake deadline.
func TestRunIsBoundedBySetTimeout(t *testing.T) {
	host, port := startStallingChannelServer(t)
	client := &sshlib.SSHClient{}
	client.SetTimeout(1)
	connect(t, client, host, port)
	done := make(chan error, 1)
	go func() {
		_, err := client.Run(t.Context(), "id")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run succeeded against a server that never opens the channel")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Run still blocked 4s after SetTimeout(1)")
	}
}

// A command that runs longer than the timeout must still complete: the timeout
// bounds opening the session, not the command itself.
func TestRunAllowsCommandsLongerThanSetTimeout(t *testing.T) {
	host, port := startCommandServer(t, true, 2*time.Second, "done")
	client := &sshlib.SSHClient{}
	client.SetTimeout(1)
	connect(t, client, host, port)
	defer closeClient(t, client)
	output, err := client.Run(t.Context(), "sleep 2; echo done")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if output != "done" {
		t.Fatalf("Run() = %q, want %q", output, "done")
	}
}

// A server that opens the channel but never answers the exec request must not
// hold Run forever.
func TestRunBoundsExecRequestBySetTimeout(t *testing.T) {
	host, port := startCommandServer(t, false, 0, "")
	client := &sshlib.SSHClient{}
	client.SetTimeout(1)
	connect(t, client, host, port)
	done := make(chan error, 1)
	go func() {
		_, err := client.Run(t.Context(), "id")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run succeeded against a server that never answers exec")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Run still blocked 4s after SetTimeout(1)")
	}
}

// startCommandServer authenticates clients and accepts session channels. When
// replyExec is set it acknowledges the exec request, waits for delay, writes
// output and exits with status 0; otherwise it never answers the exec request.
func startCommandServer(t *testing.T, replyExec bool, delay time.Duration, output string) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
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
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChannel := range chans {
					channel, requests, err := newChannel.Accept()
					if err != nil {
						return
					}
					go func() {
						defer func() { _ = channel.Close() }()
						for req := range requests {
							if req.Type != "exec" {
								_ = req.Reply(false, nil)
								continue
							}
							if !replyExec {
								<-release
								return
							}
							_ = req.Reply(true, nil)
							select {
							case <-time.After(delay):
							case <-release:
								return
							}
							_, _ = channel.Write([]byte(output))
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}()
				}
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// startStallingChannelServer authenticates clients and then never answers a
// channel open request.
func startStallingChannelServer(t *testing.T) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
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
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _, reqs, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				<-release
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}
