package websocket

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A server that sends a frame right after the 101 response leaves it in the
// dialer's read buffer. bufferedConn must feed those bytes to the frame reader
// so the frame is parsed, not copied as raw text or left behind, and reading it
// must not wait for the connection to close.
func TestBufferedConnReadsFrameBufferedAfterHandshake(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	reader := bufio.NewReaderSize(client, 128)
	frame := ws.MustCompileFrame(ws.NewFrame(ws.OpText, true, []byte("hello")))

	wrote := make(chan struct{})
	go func() {
		_, _ = server.Write(frame)
		close(wrote)
	}()
	_, err := reader.Peek(len(frame))
	require.NoError(t, err)
	<-wrote

	conn := &bufferedConn{Conn: client, reader: reader}
	type result struct {
		msg []byte
		op  ws.OpCode
		err error
	}
	done := make(chan result, 1)
	go func() {
		msg, op, readErr := readServerMessage(conn, maxMessageSize)
		done <- result{msg: msg, op: op, err: readErr}
	}()
	select {
	case got := <-done:
		require.NoError(t, got.err)
		require.Equal(t, ws.OpText, got.op)
		require.Equal(t, []byte("hello"), got.msg)
	case <-time.After(time.Second):
		t.Fatal("reading a buffered handshake frame waited for EOF")
	}
}

// The request path must read a greeting frame buffered with the 101 response
// through the ws frame reader. Copying the buffer as text and then reading the
// connection loses the frame and waits for EOF.
func TestWebSocketGreetingFrameInHandshakeBufferIsRead(t *testing.T) {
	frame := ws.MustCompileFrame(ws.NewFrame(ws.OpText, true, []byte("greeting")))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, rw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_, _ = rw.Write(frame)
		if err := rw.Flush(); err != nil {
			return
		}
		// Keep the connection open until the client sends its input, so a read
		// that skipped the buffered frame waits and then fails on close.
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _, _ = wsutil.ReadClientData(conn)
	}))
	defer server.Close()

	target := strings.ReplaceAll(server.URL, "http", "ws")
	request := headerRequest(t, target, nil)

	var gotEvent output.InternalEvent
	err := request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), target), nil, nil, func(event *output.InternalWrappedEvent) {
		gotEvent = event.InternalEvent
	})
	require.NoError(t, err)
	require.Contains(t, fmt.Sprintf("%v", gotEvent["response"]), "greeting")
}
