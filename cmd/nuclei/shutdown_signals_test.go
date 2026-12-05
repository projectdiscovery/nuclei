//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestShutdownSignalsIncludeSIGTERM(t *testing.T) {
	require.Contains(t, shutdownSignals, os.Interrupt)
	require.Contains(t, shutdownSignals, syscall.Signal(syscall.SIGTERM))

	c := make(chan os.Signal, 1)
	signal.Notify(c, shutdownSignals...)
	defer signal.Stop(c)
	require.NoError(t, syscall.Kill(os.Getpid(), syscall.SIGTERM))
	select {
	case sig := <-c:
		require.Equal(t, syscall.SIGTERM, sig)
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not reach the shutdown handler")
	}
}
