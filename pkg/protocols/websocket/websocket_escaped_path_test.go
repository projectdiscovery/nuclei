package websocket

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A target path carries its own escapes, and %2F addresses a different resource
// than /. A template address without a path takes the target's path, so it has
// to take it raw: dialing /a/b instead of /a%2Fb sends the request to a resource
// the target never named.
func TestWebSocketInputEscapedPathIsDialed(t *testing.T) {
	paths := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case paths <- r.RequestURI:
		default:
		}
		conn, _, _, err := ws.HTTPUpgrader{}.Upgrade(r, w)
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			if _, op, err := wsutil.ReadClientData(conn); err == nil {
				_ = wsutil.WriteServerMessage(conn, op, []byte("ok"))
			}
		}()
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	address := strings.Replace(server.URL, "http://", "ws://", 1)
	input := address + "/a%2Fb"
	request := &Request{ID: "escaped-path-ws", Address: address, Inputs: []*Input{{Data: "ping", Name: "first"}}}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "escaped-path-ws"})
	require.NoError(t, request.Compile(executerOpts))

	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), input), nil, nil, func(*output.InternalWrappedEvent) {}))
	require.Equal(t, "/a%2Fb", <-paths)
}
