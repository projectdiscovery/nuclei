package rsync_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/libs/rsync"
)

func TestSharedProbeCancellation(t *testing.T) {
	baseCtx := initTestExec(t, "exec-rsync-shared-cancel")
	host, port := startMockRsyncServer(t, "tcp", "127.0.0.1:0", func(c net.Conn) {
		_, _ = readClientGreeting(c)
		time.Sleep(400 * time.Millisecond)
		_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
	})

	ctxA, cancelA := context.WithTimeout(baseCtx, 150*time.Millisecond)
	defer cancelA()

	var wg sync.WaitGroup
	var errA, errB error
	var respB rsync.IsRsyncResponse
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errA = rsync.IsRsync(ctxA, host, port)
	}()
	time.Sleep(50 * time.Millisecond)
	go func() {
		defer wg.Done()
		respB, errB = rsync.IsRsync(baseCtx, host, port)
	}()
	wg.Wait()

	if errA == nil {
		t.Errorf("expected cancelled caller A to fail, got nil")
	}
	if errB != nil || !respB.IsRsync {
		t.Errorf("live caller B failed because caller A's context expired: err=%v resp=%+v", errB, respB)
	}
}
