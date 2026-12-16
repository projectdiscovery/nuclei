package websocket

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A server that sends data right after the upgrade leaves it in the dialer's
// read buffer. Reading only those bytes must return without waiting for the
// connection to close.
func TestReadBufferedResponseDoesNotWaitForEOF(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	reader := bufio.NewReaderSize(server, 16)

	wrote := make(chan struct{})
	go func() {
		_, _ = client.Write([]byte("hello"))
		close(wrote)
	}()
	_, err := reader.Peek(5)
	require.NoError(t, err)
	<-wrote

	var responseBuilder strings.Builder
	done := make(chan struct{})
	go func() {
		readBufferedResponse(reader, &responseBuilder)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reading buffered handshake data waited for EOF")
	}
	require.Equal(t, "hello", responseBuilder.String())
}
