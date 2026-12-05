package ssh_test

import (
	"context"
	"testing"
	"time"

	sshlib "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/ssh"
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
