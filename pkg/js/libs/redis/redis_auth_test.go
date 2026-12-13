package redis

import (
	"context"
	"net"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// replyServer answers the first request on every connection with reply.
func replyServer(t *testing.T, reply string) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 64)
				if _, err := conn.Read(buf); err == nil {
					_, _ = conn.Write([]byte(reply))
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestIsAuthenticatedReportsWhetherAuthIsRequired(t *testing.T) {
	executionID := "redis-is-authenticated"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: executionID}))
	t.Cleanup(func() { protocolstate.Close(executionID) })
	ctx := context.WithValue(context.Background(), "executionId", executionID) //nolint:staticcheck

	required, err := IsAuthenticated(ctx, "127.0.0.1", replyServer(t, "-NOAUTH Authentication required.\r\n"))
	require.NoError(t, err)
	require.True(t, required, "a server that answers NOAUTH requires authentication")

	required, err = IsAuthenticated(ctx, "127.0.0.1", replyServer(t, "+PONG\r\n"))
	require.NoError(t, err)
	require.False(t, required, "a server that answers PONG without a password does not")

	_, err = IsAuthenticated(ctx, "127.0.0.1", replyServer(t, "HTTP/1.1 400 Bad Request\r\n\r\n"))
	require.Error(t, err, "a port that does not speak redis is not an answer")
}
